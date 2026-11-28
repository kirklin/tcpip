//! UDP sockets, datagram by datagram.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::{icmpv4, icmpv6, ipv4, ipv6, protocol, udp as wire};
use tcpip::{Datagram, DropReason, Error, Interface, Local, Offload, Received, UdpOptions, UdpSocket};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Ip, Sent, Transport, fragments, udp};
use xtun_wire::{Checksum, Gso, GsoKind};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

/// The datagram the stack has sent next: where from, where to, and its data.
fn sent(script: &mut Script) -> (SocketAddr, SocketAddr, Vec<u8>) {
    script.collect();
    let packet = script.expect();
    let Transport::Udp(src, dst, data) = packet.transport else { panic!("{packet:?}") };
    (SocketAddr::new(packet.src, src), SocketAddr::new(packet.dst, dst), data)
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index * 31 % 251) as u8).collect()
}

#[test]
fn a_datagram_reaches_the_socket_on_its_port_and_the_answer_goes_back() {
    for (peer, local) in [("10.0.0.2:4000", "10.0.0.1:53"), ("[fd00::2]:4000", "[fd00::1]:53")] {
        let (peer, local) = (addr(peer), addr(local));
        let mut script = Script::new();
        let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
        assert_eq!((socket.local(), socket.local_port(), socket.peer_addr()), (Local::Port(53), Some(53), None));
        assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
        let mut ip = Ip::new(peer.ip(), local.ip(), protocol::UDP);
        ip.tos = 0x2a;
        ip.hop_limit = 61;
        script.inject(&packet::udp_in(&ip, 4000, 53, b"a question"));
        script.expect_nothing();
        let datagram = socket.try_recv().unwrap();
        assert_eq!((datagram.src, datagram.dst, &datagram.payload[..]), (peer, local, &b"a question"[..]));
        assert_eq!((datagram.interface, datagram.tos, datagram.hop_limit, datagram.segment_size), (Some(script.interface.id()), Some(0x2a), Some(61), None));
        assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
        // The answer comes from the address that was asked.
        assert_eq!(socket.try_send(&[datagram.reply(Bytes::from_static(b"an answer"))]), Ok(1));
        script.collect();
        let answer = script.expect();
        assert_eq!((answer.src, answer.dst, answer.hop_limit, answer.tos, answer.dont_fragment), (local.ip(), peer.ip(), 64, 0, false));
        assert_eq!(answer.transport, Transport::Udp(53, 4000, b"an answer".to_vec()));
        // One that names where it goes and nothing else leaves from the address its route
        // gives.
        assert_eq!(tcpip_sim::now(socket.send_to(Bytes::from_static(b"unasked"), peer)), Ok(()));
        assert_eq!(sent(&mut script), (local, peer, b"unasked".to_vec()));
        assert_eq!(script.stack.stats().dropped_total(), 0);
        assert_eq!(script.stack.memory_used(), 0);
    }
}

#[test]
fn the_most_specific_socket_takes_a_datagram() {
    let mut script = Script::with(Interface::ip().any_address(true));
    let any = script.stack.udp_bind(Local::Any, UdpOptions::default()).unwrap();
    let port = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let exact = script.stack.udp_bind(Local::Addr(addr("10.0.0.1:53")), UdpOptions::default()).unwrap();
    script.inject(&udp(addr("10.0.0.2:1"), addr("10.0.0.1:53"), b"to the address"));
    script.inject(&udp(addr("[fd00::2]:2"), addr("[fd00::1]:53"), b"to the port"));
    script.inject(&udp(addr("10.0.0.2:3"), addr("10.0.0.1:54"), b"to another port"));
    script.inject(&udp(addr("10.0.0.2:4"), addr("192.0.2.7:53"), b"to another host"));
    assert_eq!(&exact.try_recv().unwrap().payload[..], b"to the address");
    assert_eq!(exact.try_recv(), Err(Error::WouldBlock));
    assert_eq!(&port.try_recv().unwrap().payload[..], b"to the port");
    assert_eq!(&port.try_recv().unwrap().payload[..], b"to another host", "a port is bound on every address that packets for the stack go to");
    assert_eq!(&any.try_recv().unwrap().payload[..], b"to another port");
    // Once the socket of the address is gone, the socket of the port takes its datagrams.
    drop(exact);
    script.inject(&udp(addr("10.0.0.2:1"), addr("10.0.0.1:53"), b"again"));
    assert_eq!(&port.try_recv().unwrap().payload[..], b"again");
    script.expect_nothing();
}

#[test]
fn a_port_is_bound_once_and_a_port_of_zero_is_one_the_stack_chooses() {
    let script = Script::new();
    let stack = &script.stack;
    let first = stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    assert_eq!(stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap_err(), Error::AddressInUse);
    // The same port on one address is another binding.
    let exact = stack.udp_bind(Local::Addr(addr("10.0.0.1:53")), UdpOptions::default()).unwrap();
    assert_eq!(stack.udp_bind(Local::Addr(addr("10.0.0.1:53")), UdpOptions::default()).unwrap_err(), Error::AddressInUse);
    let any = stack.udp_bind(Local::Any, UdpOptions::default()).unwrap();
    assert_eq!(stack.udp_bind(Local::Any, UdpOptions::default()).unwrap_err(), Error::AddressInUse);
    assert_eq!(stack.udp_bind(Local::Port(54), UdpOptions { receivers: 0, ..UdpOptions::default() }).unwrap_err(), Error::InvalidInput);
    drop((first, exact, any));
    stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    // Ports the stack chooses are above 49151 and differ.
    let chosen: Vec<UdpSocket> = (0..200).map(|_| stack.udp_bind(Local::Port(0), UdpOptions::default()).unwrap()).collect();
    let mut ports: Vec<u16> = chosen.iter().map(|socket| socket.local_port().unwrap()).collect();
    assert!(ports.iter().all(|port| *port >= 49_152));
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 200);
    let on_address = stack.udp_bind(Local::Addr(addr("10.0.0.1:0")), UdpOptions::default()).unwrap();
    let Local::Addr(bound) = on_address.local() else { panic!() };
    assert!(bound.port() >= 49_152 && !ports.contains(&bound.port()), "a port that is bound on every address is not free on one");
}

#[test]
fn datagrams_that_cannot_be_are_dropped() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let good = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"data");
    // A wrong checksum.
    let mut wrong = good.clone();
    *wrong.last_mut().unwrap() ^= 1;
    script.inject(&wrong);
    assert_eq!(drops(&script, DropReason::TransportChecksum), 1);
    // The same from a device that has checked it is taken as it is.
    script.inject_all([Received { checksum: Checksum::Valid, ..Received::borrowed(&wrong) }]);
    assert_eq!(socket.try_recv().unwrap().payload.len(), 4);
    // No checksum at all: allowed over IPv4, not over IPv6.
    let mut none = good.clone();
    none[26..28].copy_from_slice(&[0, 0]);
    script.inject(&none);
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"data");
    let mut none_v6 = udp(addr("[fd00::2]:4000"), addr("[fd00::1]:53"), b"data");
    none_v6[46..48].copy_from_slice(&[0, 0]);
    script.inject(&none_v6);
    assert_eq!(drops(&script, DropReason::TransportChecksum), 2);
    // A header that is cut short, and a length that reaches beyond the packet.
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), protocol::UDP).build(&good[20..26]));
    let mut long = good.clone();
    long[24..26].copy_from_slice(&200u16.to_be_bytes());
    script.inject(&long);
    assert_eq!(drops(&script, DropReason::TransportHeader), 2);
    // A length that is shorter than the packet: what lies behind it is no part of the
    // datagram.
    let mut padded = good.clone();
    padded.extend_from_slice(b"padding");
    padded[2..4].copy_from_slice(&(good.len() as u16 + 7).to_be_bytes());
    padded[10..12].copy_from_slice(&[0, 0]);
    let checksum = xtun_wire::checksum::Sum::ZERO.bytes(&padded[..20]).checksum();
    padded[10..12].copy_from_slice(&checksum.to_be_bytes());
    script.inject(&padded);
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"data");
    // A wrong checksum on a datagram for nobody: no word about a packet that may not be
    // what it says.
    let mut stray = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:99"), b"data");
    *stray.last_mut().unwrap() ^= 1;
    script.inject(&stray);
    assert_eq!((drops(&script, DropReason::TransportChecksum), drops(&script, DropReason::NoSocket)), (3, 0));
    script.expect_nothing();
    assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
}

#[test]
fn a_datagram_for_a_port_nobody_is_bound_to_is_answered_with_an_error() {
    for (peer, local) in [("10.0.0.2:4000", "10.0.0.1:53"), ("[fd00::2]:4000", "[fd00::1]:53")] {
        let mut script = Script::new();
        let datagram = udp(addr(peer), addr(local), b"anyone?");
        script.inject(&datagram);
        assert_eq!(drops(&script, DropReason::NoSocket), 1);
        let error = script.expect();
        assert_eq!((error.src, error.dst), (addr(local).ip(), addr(peer).ip()));
        match error.transport {
            Transport::Icmpv4(message, quote) => {
                assert_eq!(message, icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PORT, mtu: 0 });
                assert_eq!(quote, datagram);
            }
            Transport::Icmpv6(message, quote) => {
                assert_eq!(message, icmpv6::Message::DestinationUnreachable { code: icmpv6::unreachable::PORT });
                assert_eq!(quote, datagram);
            }
            other => panic!("{other:?}"),
        }
    }
    // One that went to many is left without an answer.
    let mut script = Script::new();
    script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.255:53"), b"anyone?"));
    assert_eq!(drops(&script, DropReason::NoSocket), 1);
    script.expect_nothing();
    // A socket takes what goes to the broadcast address of its link.
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.255:53"), b"everyone"));
    assert_eq!(socket.try_recv().unwrap().dst, addr("10.0.0.255:53"));
}

#[test]
fn what_arrives_beyond_the_receive_buffer_is_dropped() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions { receive_buffer: 4000, ..UdpOptions::default() }).unwrap();
    // Datagrams of 1000 bytes are kept in memory of exactly their size.
    let data = payload(1000);
    for _ in 0..6 {
        script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &data));
    }
    assert_eq!((drops(&script, DropReason::ReceiveBuffer), script.stack.memory_used()), (2, 4000));
    assert_eq!(socket.try_recv().unwrap().payload, data);
    assert_eq!(script.stack.memory_used(), 3000);
    script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &data));
    assert_eq!(drops(&script, DropReason::ReceiveBuffer), 2, "there is room again");
    // A datagram that is larger than the buffer is taken when nothing else waits.
    let mut out = Vec::new();
    assert_eq!(socket.try_recv_many(&mut out, 3), Ok(3));
    assert_eq!(socket.try_recv_many(&mut out, 3), Ok(1));
    assert_eq!(socket.try_recv_many(&mut out, 3), Err(Error::WouldBlock));
    assert_eq!((out.len(), script.stack.memory_used()), (4, 0));
    // Fragments make a datagram of 6000 bytes.
    let large = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &payload(6000));
    for fragment in fragments(&large, 1480, 5) {
        script.inject(&fragment);
    }
    assert_eq!(socket.try_recv().unwrap().payload.len(), 6000);
    // What waits when the socket is closed is let go.
    script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &data));
    assert_eq!(script.stack.memory_used(), 1000);
    drop(socket);
    assert_eq!(script.stack.memory_used(), 0);
    assert_eq!(script.stack.stats().dropped_total(), 2);
}

/// Puts the fragments the stack has sent together again and reads the packet they make.
/// Returns it with the sizes of the fragments as packets.
fn reassembled(script: &mut Script) -> (packet::Parsed, Vec<usize>) {
    script.collect();
    let mut pieces: Vec<(usize, bool, Vec<u8>)> = Vec::new();
    let mut sizes = Vec::new();
    let mut whole: Option<Ip> = None;
    let mut ids = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        let bytes = &sent.bytes;
        sizes.push(bytes.len());
        assert!(sent.gso.is_none() && !sent.partial, "a fragment leaves with its checksums done");
        if bytes[0] >> 4 == 4 {
            let header = ipv4::Header::parse(bytes, true).unwrap();
            assert!(!header.dont_fragment && header.total_len == bytes.len());
            ids.push(u32::from(header.id));
            pieces.push((header.fragment_offset, header.more_fragments, bytes[header.header_len..].to_vec()));
            whole.get_or_insert_with(|| Ip::new(header.src.into(), header.dst.into(), header.protocol));
        } else {
            let header = ipv6::Header::parse(bytes).unwrap();
            let upper = ipv6::walk(bytes, &header).unwrap();
            let fragment = upper.fragment.expect("a fragment header");
            ids.push(fragment.id);
            pieces.push((fragment.offset, fragment.more, bytes[upper.offset..].to_vec()));
            whole.get_or_insert_with(|| Ip::new(header.src.into(), header.dst.into(), fragment.next_header));
        }
    }
    assert!(ids.windows(2).all(|pair| pair[0] == pair[1]), "the fragments of a packet carry one identification");
    let mut data = Vec::new();
    for (index, (offset, more, piece)) in pieces.iter().enumerate() {
        assert_eq!(*offset, data.len(), "the fragments follow one another");
        assert_eq!(*more, index + 1 < pieces.len());
        assert!(!*more || piece.len().is_multiple_of(8));
        data.extend_from_slice(piece);
    }
    (packet::parse(&whole.expect("the stack has sent fragments").build(&data)), sizes)
}

#[test]
fn a_datagram_that_is_larger_than_the_link_takes_goes_in_fragments() {
    for (peer, v6) in [("10.0.0.2:4000", false), ("[fd00::2]:4000", true)] {
        let peer = addr(peer);
        let mut script = Script::new();
        let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
        let data = payload(4000);
        // Its payload in two pieces of memory, as an application may hand it in.
        assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]), Ok(1));
        let (whole, sizes) = reassembled(&mut script);
        assert!(whole.transport == Transport::Udp(53, 4000, data.clone()));
        // Whole units of eight bytes in every fragment but the last, and as many as fit.
        assert_eq!(sizes, if v6 { vec![1496, 1496, 1160] } else { vec![1500, 1500, 1068] });
        // A datagram that just fits goes whole.
        let fits = if v6 { 1452 } else { 1472 };
        assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from(payload(fits)))]), Ok(1));
        script.collect();
        let (_, one) = script.next_sent().unwrap();
        assert_eq!(one.bytes.len(), 1500);
        script.expect_nothing();
        // A socket that sends datagrams whole or not at all.
        let whole_only = script.stack.udp_bind(Local::Port(54), UdpOptions { dont_fragment: true, ..UdpOptions::default() }).unwrap();
        assert_eq!(whole_only.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]), Err(Error::MessageTooLong));
        assert_eq!(whole_only.try_send(&[Datagram::to(peer, Bytes::from(payload(fits)))]), Ok(1));
        script.collect();
        let packet = script.expect();
        assert_eq!(packet.dont_fragment, !v6);
        // No datagram is longer than its length field can say.
        assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from(vec![0u8; 65_528]))]), Err(Error::MessageTooLong));
        assert_eq!(script.stack.memory_used(), 0);
    }
}

#[test]
fn fragments_that_arrive_are_put_together() {
    for (peer, local) in [("10.0.0.2:4000", "10.0.0.1:53"), ("[fd00::2]:4000", "[fd00::1]:53")] {
        let mut script = Script::new();
        let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
        let data = payload(5000);
        let whole = udp(addr(peer), addr(local), &data);
        let mut pieces = fragments(&whole, 1024, 77);
        assert_eq!(pieces.len(), 5);
        // The last one first, and one of them twice.
        pieces.reverse();
        pieces.insert(2, pieces[1].clone());
        for (index, piece) in pieces.iter().enumerate() {
            assert_eq!(socket.try_recv(), Err(Error::WouldBlock), "before fragment {index}");
            script.inject(piece);
        }
        let datagram = socket.try_recv().unwrap();
        assert_eq!((datagram.src, datagram.dst, &datagram.payload[..]), (addr(peer), addr(local), &data[..]));
        assert_eq!(drops(&script, DropReason::Reassembly), 1, "the fragment that came twice");
        assert_eq!(script.stack.next_timer(), None);
        // A wrong checksum shows once the datagram is whole.
        let mut wrong = whole.clone();
        *wrong.last_mut().unwrap() ^= 1;
        for piece in fragments(&wrong, 1024, 78) {
            script.inject(&piece);
        }
        assert_eq!(drops(&script, DropReason::TransportChecksum), 1);
        assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
        script.expect_nothing();
        drop(socket);
        assert_eq!(script.stack.memory_used(), 0);
    }
}

#[test]
fn a_packet_whose_fragments_do_not_all_arrive_is_given_up_and_its_sender_told() {
    for (peer, local, patience) in [("10.0.0.2:4000", "10.0.0.1:53", 30), ("[fd00::2]:4000", "[fd00::1]:53", 60)] {
        let mut script = Script::new();
        let _socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
        let whole = udp(addr(peer), addr(local), &payload(3000));
        let pieces = fragments(&whole, 1024, 9);
        // The first and the last of three arrive.
        script.inject(&pieces[0]);
        script.sleep(Duration::from_secs(5));
        script.inject(&pieces[2]);
        assert!(script.stack.memory_used() > 2000);
        assert_eq!(script.stack.next_timer(), Some(tcpip::Instant::from_secs(patience)), "the time counts from the first fragment that arrived");
        script.run_until(tcpip::Instant::from_millis(patience * 1000 - 1));
        script.expect_nothing();
        script.sleep(Duration::from_millis(1));
        let error = script.expect();
        assert_eq!((error.src, error.dst), (addr(local).ip(), addr(peer).ip()));
        match error.transport {
            Transport::Icmpv4(message, quote) => {
                assert_eq!(message, icmpv4::Message::TimeExceeded { code: icmpv4::time_exceeded::REASSEMBLY });
                assert_eq!(quote[..], pieces[0][..548], "as much of the first fragment as an error holds");
            }
            Transport::Icmpv6(message, quote) => {
                assert_eq!(message, icmpv6::Message::TimeExceeded { code: icmpv6::time_exceeded::REASSEMBLY });
                assert_eq!(quote, pieces[0]);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!((script.stack.memory_used(), script.stack.next_timer()), (0, None));
        assert_eq!(drops(&script, DropReason::Reassembly), 1);
        // The middle one arrives too late: it waits for the others in vain, and nobody is told
        // about a packet whose beginning is not there.
        script.inject(&pieces[1]);
        script.sleep(Duration::from_secs(patience));
        script.expect_nothing();
        assert_eq!((script.stack.memory_used(), drops(&script, DropReason::Reassembly)), (0, 2));
    }
}

#[test]
fn fragments_that_overlap_or_cannot_be_are_refused() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let whole = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &payload(3000));
    let pieces = fragments(&whole, 1024, 9);
    // The second fragment again, moved eight bytes forward into the first.
    let mut ip = Ip::new(Script::peer_v4(), Script::local_v4(), protocol::UDP);
    ip.id = 9;
    ip.more_fragments = true;
    ip.fragment_offset = 1016;
    script.inject(&pieces[0]);
    script.inject(&ip.build(&whole[20 + 1016..20 + 2040]));
    for piece in &pieces[1..] {
        script.inject(piece);
    }
    assert_eq!(socket.try_recv(), Err(Error::WouldBlock), "what overlapped is given up as a whole");
    assert_eq!(drops(&script, DropReason::Reassembly), 3);
    // A fragment that is not the last and does not end on a unit of eight bytes.
    ip.id = 10;
    ip.fragment_offset = 0;
    script.inject(&ip.build(&whole[20..20 + 1001]));
    assert_eq!(drops(&script, DropReason::Reassembly), 4);
    // The same over IPv6: the sender is told that the length is wrong.
    let whole_v6 = udp(addr("[fd00::2]:4000"), addr("[fd00::1]:53"), &payload(3000));
    let mut header = [0u8; ipv6::FRAGMENT_LEN];
    ipv6::Fragment { next_header: protocol::UDP, offset: 0, more: true, id: 11 }.emit(&mut header);
    let mut ip_v6 = Ip::new(Script::peer_v6(), Script::local_v6(), protocol::UDP);
    ip_v6.extensions = Some((protocol::FRAGMENT, header.to_vec()));
    script.inject(&ip_v6.build(&whole_v6[40..40 + 1001]));
    let Transport::Icmpv6(message, _) = script.expect().transport else { panic!() };
    assert_eq!(message, icmpv6::Message::ParameterProblem { code: ipv6::PROBLEM_FIELD, pointer: 4 });
    // One that would make the packet longer than a packet can be: the sender is told where
    // the offset stands.
    script.sleep(Duration::from_secs(2));
    ipv6::Fragment { next_header: protocol::UDP, offset: 65_528, more: false, id: 12 }.emit(&mut header);
    ip_v6.extensions = Some((protocol::FRAGMENT, header.to_vec()));
    script.inject(&ip_v6.build(&[0u8; 16]));
    let Transport::Icmpv6(message, _) = script.expect().transport else { panic!() };
    assert_eq!(message, icmpv6::Message::ParameterProblem { code: ipv6::PROBLEM_FIELD, pointer: 42 });
    // A packet that calls itself a fragment and is whole (RFC 6946) is taken as it is.
    ipv6::Fragment { next_header: protocol::UDP, offset: 0, more: false, id: 13 }.emit(&mut header);
    ip_v6.extensions = Some((protocol::FRAGMENT, header.to_vec()));
    let small = udp(addr("[fd00::2]:4000"), addr("[fd00::1]:53"), b"whole");
    script.inject(&ip_v6.build(&small[40..]));
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"whole");
    script.expect_nothing();
}

#[test]
fn a_socket_that_takes_everything_answers_from_wherever_a_datagram_went() {
    let mut script = Script::with(Interface::ip().any_address(true));
    let socket = script.stack.udp_bind(Local::Any, UdpOptions::default()).unwrap();
    assert_eq!((socket.local(), socket.local_port()), (Local::Any, None));
    for (client, server) in [("10.0.0.2:4000", "192.0.2.53:53"), ("[fd00::2]:4000", "[2001:db8::53]:853")] {
        let (client, server) = (addr(client), addr(server));
        script.inject(&udp(client, server, b"a question for another host"));
        let datagram = socket.try_recv().unwrap();
        assert_eq!((datagram.src, datagram.dst), (client, server));
        assert_eq!(socket.try_send(&[datagram.reply(Bytes::from_static(b"its answer"))]), Ok(1));
        assert_eq!(sent(&mut script), (server, client, b"its answer".to_vec()));
        // Any source address, without a datagram to answer.
        assert_eq!(socket.try_send(&[Datagram::new(server, client, Bytes::from_static(b"more"))]), Ok(1));
        assert_eq!(sent(&mut script), (server, client, b"more".to_vec()));
        // A socket without a port of its own has to be told the port.
        assert_eq!(socket.try_send(&[Datagram::to(client, Bytes::new())]), Err(Error::InvalidInput));
    }
    // A socket that is bound to an address or a port sends from nowhere else.
    let port = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let from = |src: &str| Datagram::new(addr(src), addr("10.0.0.2:4000"), Bytes::new());
    assert_eq!(port.try_send(&[from("192.0.2.53:53")]), Err(Error::AddressNotAvailable));
    assert_eq!(port.try_send(&[from("10.0.0.1:54")]), Err(Error::AddressNotAvailable));
    assert_eq!(port.try_send(&[from("10.0.0.1:53")]), Ok(1));
    assert_eq!(port.try_send(&[from("10.0.0.1:0")]), Ok(1));
    let exact = script.stack.udp_bind(Local::Addr(addr("10.0.0.1:54")), UdpOptions::default()).unwrap();
    assert_eq!(exact.try_send(&[from("127.0.0.1:54")]), Err(Error::AddressNotAvailable));
    assert_eq!(exact.try_send(&[from("0.0.0.0:0")]), Ok(1));
    // Where a datagram goes has to be said, in the family it comes from.
    assert_eq!(exact.try_send(&[Datagram::to(addr("10.0.0.2:0"), Bytes::new())]), Err(Error::InvalidInput));
    assert_eq!(exact.try_send(&[Datagram::to(addr("0.0.0.0:9"), Bytes::new())]), Err(Error::InvalidInput));
    assert_eq!(exact.try_send(&[Datagram::new(addr("10.0.0.1:54"), addr("[fd00::2]:9"), Bytes::new())]), Err(Error::InvalidInput));
}

#[test]
fn the_receive_ends_of_a_socket_share_the_datagrams_by_where_they_come_from() {
    let mut script = Script::with(Interface::ip().any_address(true));
    let socket = script.stack.udp_bind(Local::Any, UdpOptions { receivers: 4, ..UdpOptions::default() }).unwrap();
    assert_eq!(socket.receivers(), 4);
    let ends: Vec<UdpSocket> = (0..4).map(|index| socket.receiver(index)).collect();
    // Three rounds of datagrams from a hundred clients.
    for round in 0..3u8 {
        for client in 0..100u16 {
            let src = SocketAddr::new(IpAddr::from([10, 0, 1, (client % 50) as u8]), 4000 + client);
            script.inject(&udp(src, addr("192.0.2.1:443"), &[round]));
        }
    }
    let mut seen = std::collections::HashMap::new();
    let mut counts = [0usize; 4];
    for (index, end) in ends.iter().enumerate() {
        let mut out = Vec::new();
        while end.try_recv_many(&mut out, 64).is_ok() {}
        counts[index] = out.len();
        let mut rounds = std::collections::HashMap::new();
        for datagram in out {
            assert_eq!(*seen.entry(datagram.src).or_insert(index), index, "a client always reaches the same end");
            let next = rounds.entry(datagram.src).or_insert(0u8);
            assert_eq!(datagram.payload[0], *next, "in the order its datagrams arrived");
            *next += 1;
        }
    }
    assert_eq!((seen.len(), counts.iter().sum::<usize>()), (100, 300));
    assert!(counts.iter().all(|count| *count >= 30), "every end has its share: {counts:?}");
}

#[test]
fn a_socket_with_a_peer_hears_only_that_peer_and_what_routers_say_about_it() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(5000), UdpOptions::default()).unwrap();
    let peer = addr("10.0.0.2:53");
    socket.connect(peer);
    assert_eq!(socket.peer_addr(), Some(peer));
    script.inject(&udp(addr("10.0.0.3:53"), addr("10.0.0.1:5000"), b"from a stranger"));
    assert_eq!(drops(&script, DropReason::NoSocket), 1);
    assert!(matches!(script.expect().transport, Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PORT, .. }, _)));
    script.inject(&udp(peer, addr("10.0.0.1:5000"), b"from the peer"));
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"from the peer");
    // It sends to nobody else.
    assert_eq!(socket.try_send(&[Datagram::to(addr("10.0.0.3:53"), Bytes::new())]), Err(Error::InvalidInput));
    assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from_static(b"a question"))]), Ok(1));
    script.collect();
    let (_, question) = script.next_sent().unwrap();
    // Nothing listens there: the next call says so, once.
    let unreachable = |code: u8| icmpv4::Message::DestinationUnreachable { code, mtu: 0 };
    let about = |sent: &Sent, message: icmpv4::Message| packet::icmpv4(&Ip::new(peer.ip(), Script::local_v4(), protocol::ICMP), message, &sent.bytes[..28]);
    let woken = Arc::new(Woken(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    assert!(socket.poll_recv(&mut Context::from_waker(&waker)).is_pending());
    script.inject(&about(&question, unreachable(icmpv4::unreachable::PORT)));
    assert_eq!(woken.0.load(Ordering::Relaxed), 1, "whoever waits for a datagram learns of it");
    assert_eq!(socket.try_recv(), Err(Error::ConnectionRefused));
    assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
    script.inject(&about(&question, unreachable(icmpv4::unreachable::HOST)));
    assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::new())]), Err(Error::HostUnreachable));
    assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::new())]), Ok(1));
    script.inject(&about(&question, icmpv4::Message::TimeExceeded { code: icmpv4::time_exceeded::HOPS }));
    assert_eq!(socket.take_error(), Some(Error::HostUnreachable));
    assert_eq!(socket.take_error(), None);
    assert_eq!(drops(&script, DropReason::IcmpUnmatched), 0);
    // A socket that talks to everyone cannot tell which of its datagrams an error is about:
    // it goes on as before.
    socket.disconnect();
    script.inject(&about(&question, unreachable(icmpv4::unreachable::PORT)));
    assert_eq!((socket.take_error(), drops(&script, DropReason::IcmpUnmatched)), (None, 0));
    // An error about a datagram that no socket of the stack can have sent.
    drop(socket);
    script.inject(&about(&question, unreachable(icmpv4::unreachable::PORT)));
    assert_eq!(drops(&script, DropReason::IcmpUnmatched), 1);
}

struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_port_the_stack_chooses_for_every_address_is_bound_on_none() {
    let script = Script::new();
    let stack = &script.stack;
    // Half of the ports the stack chooses from are bound on one address.
    let on_address: Vec<UdpSocket> = (0..8192).map(|_| stack.udp_bind(Local::Addr(addr("10.0.0.1:0")), UdpOptions::default()).unwrap()).collect();
    let taken: std::collections::HashSet<u16> = on_address.iter().map(|socket| socket.local_port().unwrap()).collect();
    let everywhere: Vec<UdpSocket> = (0..64).map(|_| stack.udp_bind(Local::Port(0), UdpOptions::default()).unwrap()).collect();
    assert!(everywhere.iter().all(|socket| !taken.contains(&socket.local_port().unwrap())));
}

#[test]
fn a_socket_that_talks_to_one_peer_leaves_the_others_to_the_socket_on_its_port() {
    let mut script = Script::new();
    let exact = script.stack.udp_bind(Local::Addr(addr("10.0.0.1:53")), UdpOptions::default()).unwrap();
    exact.connect(addr("10.0.0.2:4000"));
    let port = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    script.inject(&udp(addr("10.0.0.3:4000"), addr("10.0.0.1:53"), b"from another"));
    script.inject(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"from the peer"));
    script.expect_nothing();
    assert_eq!(&port.try_recv().unwrap().payload[..], b"from another");
    assert_eq!(&exact.try_recv().unwrap().payload[..], b"from the peer");
    assert_eq!((exact.try_recv().err(), port.try_recv().err()), (Some(Error::WouldBlock), Some(Error::WouldBlock)));
}

#[test]
fn a_router_is_believed_no_less_than_552_bytes_and_no_error_widens_a_path() {
    let mut script = Script::new();
    let peer = addr("192.0.2.9:4000");
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let data = payload(1400);
    socket.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]).unwrap();
    script.collect();
    let (_, first) = script.next_sent().unwrap();
    let error = |mtu: u16| {
        let too_big = icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu };
        packet::icmpv4(&Ip::new("10.0.0.9".parse().unwrap(), Script::local_v4(), protocol::ICMP), too_big, &first.bytes[..28])
    };
    // An error that names a path of 100 bytes, as anyone may send who knows of the port.
    script.inject(&error(100));
    socket.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]).unwrap();
    let (_, sizes) = reassembled(&mut script);
    assert_eq!(sizes, [548, 548, 372]);
    // One that names a wider path does not make it wider.
    script.inject(&error(1400));
    socket.try_send(&[Datagram::to(peer, Bytes::from(data))]).unwrap();
    let (_, sizes) = reassembled(&mut script);
    assert_eq!(sizes, [548, 548, 372]);
}

#[test]
fn a_device_gets_no_more_than_64_datagrams_in_one_segment() {
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    let mut script = Script::with(Interface::ip().offload(offload));
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let data = payload(100 * 150);
    socket.try_send(&[Datagram { segment_size: Some(100), ..Datagram::to(addr("10.0.0.2:4000"), Bytes::from(data.clone())) }]).unwrap();
    script.collect();
    let mut carried = Vec::new();
    let mut counts = Vec::new();
    while let Some((_, segment)) = script.next_sent() {
        let Transport::Udp(_, _, piece) = segment.parse().transport else { panic!() };
        counts.push(piece.len().div_ceil(100));
        carried.extend(piece);
    }
    assert_eq!(counts, [64, 64, 22]);
    assert!(carried == data);
}

#[test]
fn a_router_that_says_a_datagram_is_too_big_makes_the_next_ones_go_in_smaller_packets() {
    let mut script = Script::new();
    let peer = addr("192.0.2.9:4000");
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let whole_only = script.stack.udp_bind(Local::Port(54), UdpOptions { dont_fragment: true, ..UdpOptions::default() }).unwrap();
    whole_only.connect(peer);
    let data = payload(1400);
    assert_eq!(whole_only.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]), Ok(1));
    script.collect();
    let (_, first) = script.next_sent().unwrap();
    assert_eq!(first.bytes.len(), 1428);
    let too_big = icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu: 1000 };
    script.inject(&packet::icmpv4(&Ip::new("10.0.0.9".parse().unwrap(), Script::local_v4(), protocol::ICMP), too_big, &first.bytes[..28]));
    // The socket that sends whole datagrams is told, and its datagrams of that size are
    // refused from now on.
    assert_eq!(whole_only.take_error(), Some(Error::MessageTooLong));
    assert_eq!(whole_only.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]), Err(Error::MessageTooLong));
    assert_eq!(whole_only.try_send(&[Datagram::to(peer, Bytes::from(payload(972)))]), Ok(1));
    script.collect();
    assert_eq!(script.next_sent().unwrap().1.bytes.len(), 1000);
    // The other socket sends to there in fragments of what the path takes.
    assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from(data.clone()))]), Ok(1));
    let (whole, sizes) = reassembled(&mut script);
    assert!(whole.transport == Transport::Udp(53, 4000, data.clone()));
    assert_eq!(sizes, [996, 452]);
    // To other hosts nothing has changed, and after ten minutes neither to this one.
    assert_eq!(socket.try_send(&[Datagram::to(addr("192.0.2.10:4000"), Bytes::from(data.clone()))]), Ok(1));
    script.collect();
    assert_eq!(script.next_sent().unwrap().1.bytes.len(), 1428);
    script.sleep(Duration::from_secs(600));
    assert_eq!(socket.try_send(&[Datagram::to(peer, Bytes::from(data))]), Ok(1));
    script.collect();
    assert_eq!(script.next_sent().unwrap().1.bytes.len(), 1428);
}

#[test]
fn several_datagrams_in_one_go_to_a_device_that_cuts_them_as_one_segment() {
    let data = payload(5000);
    let peer = addr("10.0.0.2:4000");
    let several = Datagram { segment_size: Some(1200), ..Datagram::to(peer, Bytes::from(data.clone())) };
    // A device that cuts segments gets one, with the checksum left to it.
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    let mut script = Script::with(Interface::ip().offload(offload));
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    assert_eq!(socket.try_send(std::slice::from_ref(&several)), Ok(1));
    script.collect();
    let (_, segment) = script.next_sent().unwrap();
    assert_eq!((segment.gso, segment.partial, segment.pieces), (Some(Gso { kind: GsoKind::Udp, segment_size: 1200, header_len: 28 }), true, 1));
    assert_eq!(segment.parse().transport, Transport::Udp(53, 4000, data.clone()));
    script.expect_nothing();
    // One that fits a single datagram is no segment.
    assert_eq!(socket.try_send(&[Datagram { segment_size: Some(1200), ..Datagram::to(peer, Bytes::from(payload(1200))) }]), Ok(1));
    script.collect();
    assert_eq!(script.next_sent().unwrap().1.gso, None);
    // Datagrams that the link does not take whole cannot be a segment.
    assert_eq!(socket.try_send(&[Datagram { segment_size: Some(1473), ..several.clone() }]), Err(Error::MessageTooLong));
    assert_eq!(socket.try_send(&[Datagram { segment_size: Some(0), ..several.clone() }]), Err(Error::InvalidInput));
    // Any other device gets the datagrams one by one.
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    assert_eq!(socket.try_send(std::slice::from_ref(&several)), Ok(1));
    let mut seen = Vec::new();
    for _ in 0..5 {
        let (src, dst, piece) = sent(&mut script);
        assert_eq!((src, dst), (addr("10.0.0.1:53"), peer));
        seen.push(piece);
    }
    script.expect_nothing();
    assert_eq!(seen.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 1200, 1200, 1200, 200]);
    assert_eq!(seen.concat(), data);
}

#[test]
fn a_segment_of_several_datagrams_from_a_device_reaches_the_socket_as_one() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let data = payload(30_000);
    // What a device hands over that has joined datagrams: one packet, its checksum left
    // undone, and the size of the datagrams it is made of.
    let frame = Bytes::from(udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &data));
    let (start, end) = (frame.as_ptr() as usize, frame.as_ptr() as usize + frame.len());
    let gso = Gso { kind: GsoKind::Udp, segment_size: 1400, header_len: 28 };
    let received = Received { checksum: Checksum::Partial { start: 20, offset: 6 }, gso: Some(gso), ..Received::owned(frame) };
    script.inject_all([received]);
    assert_eq!(script.stack.memory_used(), 30_028, "the memory of the frame is counted while the datagram waits");
    let datagram = socket.try_recv().unwrap();
    assert_eq!(datagram.segment_size, Some(1400));
    assert!(datagram.payload[..] == data[..]);
    let at = datagram.payload.as_ptr() as usize;
    assert!(start <= at && at + datagram.payload.len() <= end, "the payload lies in the memory that was handed over");
    let pieces: Vec<Bytes> = datagram.segments().collect();
    assert_eq!((pieces.len(), pieces[0].len(), pieces[21].len()), (22, 1400, 600));
    assert!(pieces.concat() == data);
    assert_eq!(script.stack.memory_used(), 0);
    // A datagram without segments is one segment.
    let plain = Datagram::to(addr("10.0.0.2:4000"), Bytes::from_static(b"plain"));
    assert_eq!(plain.segments().collect::<Vec<_>>(), [Bytes::from_static(b"plain")]);
    assert_eq!(Datagram::to(addr("10.0.0.2:4000"), Bytes::new()).segments().count(), 1);
}

#[test]
fn sending_waits_while_the_send_buffer_is_full() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions { send_buffer: 3000, ..UdpOptions::default() }).unwrap();
    let datagrams: Vec<Datagram> = (0..10).map(|_| Datagram::to(addr("10.0.0.2:4000"), Bytes::from(payload(972)))).collect();
    // Packets of 1000 bytes: the buffer has room until 3000 bytes wait.
    assert_eq!(socket.try_send(&datagrams), Ok(3));
    assert_eq!(socket.try_send(&datagrams[3..]), Err(Error::WouldBlock));
    assert_eq!(script.stack.memory_used(), 3000, "what waits for the device is counted");
    let woken = Arc::new(Woken(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    assert!(socket.poll_send(&mut Context::from_waker(&waker), &datagrams[3..]).is_pending());
    // The device takes them: whoever waited goes on.
    script.collect();
    assert_eq!(woken.0.load(Ordering::Relaxed), 1);
    assert_eq!(socket.poll_send(&mut Context::from_waker(&waker), &datagrams[3..]), Poll::Ready(Ok(3)));
    script.collect();
    // A datagram that cannot be sent ends the call before it: the next call meets it.
    let mixed = [datagrams[0].clone(), Datagram::to(addr("10.0.0.2:0"), Bytes::new()), datagrams[0].clone()];
    assert_eq!(socket.try_send(&mixed), Ok(1));
    assert_eq!(socket.try_send(&mixed[1..]), Err(Error::InvalidInput));
    assert_eq!(socket.try_send(&[]), Ok(0));
    script.collect();
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn sockets_of_one_stack_talk_to_each_other() {
    let script = Script::new();
    let stack = &script.stack;
    for (a, b) in [("127.0.0.1:7000", "127.0.0.1:7001"), ("[::1]:7000", "[::1]:7001"), ("10.0.0.1:7000", "10.0.0.1:7001")] {
        let (a, b) = (addr(a), addr(b));
        let (left, right) = (stack.udp_bind(Local::Addr(a), UdpOptions::default()).unwrap(), stack.udp_bind(Local::Addr(b), UdpOptions::default()).unwrap());
        // Larger than any link takes: between sockets of one stack nothing is cut.
        let data = payload(60_000);
        assert_eq!(left.try_send(&[Datagram::to(b, Bytes::from(data.clone()))]), Ok(1));
        let datagram = right.try_recv().unwrap();
        assert_eq!((datagram.src, datagram.dst, &datagram.payload[..]), (a, b, &data[..]));
        assert_eq!(right.try_send(&[datagram.reply(Bytes::from_static(b"got it"))]), Ok(1));
        assert_eq!(&left.try_recv().unwrap().payload[..], b"got it");
        // Several datagrams in one stay one on the way.
        let several = Datagram { segment_size: Some(1000), ..Datagram::to(b, Bytes::from(payload(4500))) };
        assert_eq!(left.try_send(&[several]), Ok(1));
        let datagram = right.try_recv().unwrap();
        assert_eq!((datagram.segment_size, datagram.segments().count()), (Some(1000), 5));
        // Nobody is bound there: the sender with a peer is told at once.
        left.connect(addr(if a.is_ipv4() { "127.0.0.1:9" } else { "[::1]:9" }));
        if a.ip().is_loopback() {
            assert_eq!(left.try_send(&[Datagram::to(left.peer_addr().unwrap(), Bytes::new())]), Ok(1));
            assert_eq!(left.try_recv(), Err(Error::ConnectionRefused));
        }
    }
    assert_eq!(stack.memory_used(), 0);
}

#[test]
fn a_small_datagram_in_a_large_frame_is_copied_and_a_large_one_is_kept() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    // A frame in a block of 64 KiB, as a device reads it.
    let frame = |len: usize| {
        let packet = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), &payload(len));
        let mut block = Vec::with_capacity(65_536);
        block.extend_from_slice(&packet);
        Received { data: tcpip::Data::Owned { bytes: Bytes::from(block), memory: 65_536 }, checksum: Checksum::Unverified, gso: None }
    };
    script.inject_all([frame(1200)]);
    assert_eq!(script.stack.memory_used(), 1200, "a copy of its own size, and the block is free again");
    script.inject_all([frame(40_000)]);
    assert_eq!(script.stack.memory_used(), 1200 + 65_536, "the block stays with the datagram");
    assert_eq!(socket.try_recv().unwrap().payload, payload(1200));
    assert_eq!(socket.try_recv().unwrap().payload, payload(40_000));
    // Between the two: a copy in a block of the pool.
    script.inject_all([frame(9000)]);
    assert_eq!(script.stack.memory_used(), 16_384);
    assert_eq!(socket.try_recv().unwrap().payload, payload(9000));
    assert_eq!(script.stack.memory_used(), 0);
    let _ = wire::HEADER_LEN;
}
