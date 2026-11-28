//! Echo sockets, the echo requests for other hosts, and raw sockets.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::{icmpv4, icmpv6, ipv4, ipv6, protocol};
use tcpip::{Answer, DropReason, Error, Hook, Interface, Local, Stack, UdpOptions};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Ip, Sent, Transport, echo_request, udp};

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The echo message the stack has sent next: where from, where to, whether it is a reply,
/// its identifier, its sequence number and its data.
fn echo(script: &mut Script) -> (IpAddr, IpAddr, bool, u16, u16, Vec<u8>) {
    script.collect();
    let packet = script.expect();
    match packet.transport {
        Transport::Icmpv4(icmpv4::Message::EchoRequest { id, seq }, data) => (packet.src, packet.dst, false, id, seq, data),
        Transport::Icmpv4(icmpv4::Message::EchoReply { id, seq }, data) => (packet.src, packet.dst, true, id, seq, data),
        Transport::Icmpv6(icmpv6::Message::EchoRequest { id, seq }, data) => (packet.src, packet.dst, false, id, seq, data),
        Transport::Icmpv6(icmpv6::Message::EchoReply { id, seq }, data) => (packet.src, packet.dst, true, id, seq, data),
        other => panic!("{other:?}"),
    }
}

/// An echo reply from `src` to `dst`.
fn echo_reply(src: IpAddr, dst: IpAddr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    if src.is_ipv4() {
        packet::icmpv4(&Ip::new(src, dst, protocol::ICMP), icmpv4::Message::EchoReply { id, seq }, data)
    } else {
        packet::icmpv6(&Ip::new(src, dst, protocol::ICMPV6), icmpv6::Message::EchoReply { id, seq }, data)
    }
}

#[test]
fn echo_requests_for_other_hosts_are_the_application_s_to_answer() {
    for (client, server) in [("10.0.0.2", "192.0.2.7"), ("fd00::2", "2001:db8::7")] {
        let (client, server) = (ip(client), ip(server));
        let mut script = Script::with(Interface::ip().any_address(true));
        // Nobody takes them: they are dropped.
        script.inject(&echo_request(client, server, 7, 1, b"anyone?"));
        assert_eq!(drops(&script, DropReason::NoSocket), 1);
        script.expect_nothing();
        let pings = script.stack.pings().unwrap();
        assert_eq!(script.stack.pings().unwrap_err(), Error::AddressInUse);
        assert_eq!(pings.try_recv(), Err(Error::WouldBlock));
        let mut request = Ip::new(client, server, if client.is_ipv4() { protocol::ICMP } else { protocol::ICMPV6 });
        request.hop_limit = 57;
        request.tos = 0x10;
        let data = b"the data of the request";
        script.inject(&if client.is_ipv4() {
            packet::icmpv4(&request, icmpv4::Message::EchoRequest { id: 7, seq: 2 }, data)
        } else {
            packet::icmpv6(&request, icmpv6::Message::EchoRequest { id: 7, seq: 2 }, data)
        });
        script.expect_nothing();
        let ping = pings.try_recv().unwrap();
        assert_eq!((ping.src, ping.dst, ping.id, ping.seq, &ping.payload[..]), (client, server, 7, 2, &data[..]));
        assert_eq!((ping.interface, ping.hop_limit, ping.tos), (script.interface.id(), 57, 0x10));
        // The answer comes from the host that was asked.
        pings.reply(&ping).unwrap();
        assert_eq!(echo(&mut script), (server, client, true, 7, 2, data.to_vec()));
        // One to an address of the stack is the stack's own to answer.
        let local = if client.is_ipv4() { Script::local_v4() } else { Script::local_v6() };
        script.inject(&echo_request(client, local, 7, 3, b"you?"));
        assert_eq!(echo(&mut script), (local, client, true, 7, 3, b"you?".to_vec()));
        assert_eq!(pings.try_recv(), Err(Error::WouldBlock));
        // What waits when the queue is closed is let go, and the next one can be opened.
        script.inject(&echo_request(client, server, 7, 4, b"anyone?"));
        assert!(script.stack.memory_used() > 0);
        drop(pings);
        assert_eq!(script.stack.memory_used(), 0);
        script.stack.pings().unwrap();
    }
}

#[test]
fn an_echo_request_that_arrives_in_fragments_is_answered_in_fragments() {
    for (peer, local) in [(Script::peer_v4(), Script::local_v4()), (Script::peer_v6(), Script::local_v6())] {
        let mut script = Script::new();
        let data: Vec<u8> = (0..3000u32).map(|index| (index * 7) as u8).collect();
        for piece in packet::fragments(&echo_request(peer, local, 3, 4, &data), 1024, 6) {
            script.inject(&piece);
        }
        // Three packets, which make the reply with the data of the request.
        let mut answer = Vec::new();
        let mut count = 0;
        while let Some((_, sent)) = script.next_sent() {
            assert!(sent.bytes.len() <= 1500);
            let headers = if peer.is_ipv4() { 20 } else { 48 };
            answer.extend_from_slice(&sent.bytes[headers..]);
            count += 1;
        }
        assert_eq!(count, 3);
        let whole = Ip::new(local, peer, if peer.is_ipv4() { protocol::ICMP } else { protocol::ICMPV6 }).build(&answer);
        match packet::parse(&whole).transport {
            Transport::Icmpv4(message, echoed) => assert!(message == icmpv4::Message::EchoReply { id: 3, seq: 4 } && echoed == data),
            Transport::Icmpv6(message, echoed) => assert!(message == icmpv6::Message::EchoReply { id: 3, seq: 4 } && echoed == data),
            other => panic!("{other:?}"),
        }
        assert_eq!((script.stack.memory_used(), script.stack.stats().dropped_total()), (0, 0));
    }
}

#[test]
fn an_echo_socket_sends_requests_and_gets_what_comes_back() {
    for (peer, local) in [(Script::peer_v4(), Script::local_v4()), (Script::peer_v6(), Script::local_v6())] {
        let mut script = Script::new();
        let socket = script.stack.icmp_bind(None).unwrap();
        let other = script.stack.icmp_bind(None).unwrap();
        assert_ne!(socket.id(), other.id());
        assert_eq!((socket.local_addr(), socket.try_recv()), (None, Err(Error::WouldBlock)));
        socket.try_send(peer, 1, Bytes::from_static(b"are you there")).unwrap();
        assert_eq!(echo(&mut script), (local, peer, false, socket.id(), 1, b"are you there".to_vec()));
        let mut answer = Ip::new(peer, local, if peer.is_ipv4() { protocol::ICMP } else { protocol::ICMPV6 });
        answer.hop_limit = 59;
        script.inject(&if peer.is_ipv4() {
            packet::icmpv4(&answer, icmpv4::Message::EchoReply { id: socket.id(), seq: 1 }, b"are you there")
        } else {
            packet::icmpv6(&answer, icmpv6::Message::EchoReply { id: socket.id(), seq: 1 }, b"are you there")
        });
        let reply = socket.try_recv().unwrap();
        assert_eq!((reply.from, reply.seq, &reply.payload[..], reply.hop_limit, reply.answer), (peer, 1, &b"are you there"[..], 59, Answer::Echo));
        assert_eq!(other.try_recv(), Err(Error::WouldBlock), "an answer finds the socket by the identifier of its request");
        // An answer to a request nobody sent.
        let unused = (0..=u16::MAX).find(|id| *id != socket.id() && *id != other.id()).unwrap();
        script.inject(&echo_reply(peer, local, unused, 1, b""));
        assert_eq!(drops(&script, DropReason::NoSocket), 1);
        // A request that runs out of hops: the router that dropped it reports it.
        socket.set_hop_limit(1);
        socket.try_send(peer, 2, Bytes::from_static(b"how far")).unwrap();
        script.collect();
        let (_, request) = script.next_sent().unwrap();
        assert_eq!(request.parse().hop_limit, 1);
        let router = if peer.is_ipv4() { ip("10.0.0.9") } else { ip("fd00::9") };
        let report = |sent: &Sent, v4: icmpv4::Message, v6: icmpv6::Message| {
            if peer.is_ipv4() {
                packet::icmpv4(&Ip::new(router, local, protocol::ICMP), v4, &sent.bytes)
            } else {
                packet::icmpv6(&Ip::new(router, local, protocol::ICMPV6), v6, &sent.bytes)
            }
        };
        script.inject(&report(&request, icmpv4::Message::TimeExceeded { code: 0 }, icmpv6::Message::TimeExceeded { code: 0 }));
        let reply = socket.try_recv().unwrap();
        assert_eq!((reply.from, reply.seq, reply.payload.len(), reply.answer), (router, 2, 0, Answer::HopsExceeded));
        // One that cannot be delivered, and one that is too large for a link.
        script.sleep(Duration::from_secs(1));
        let unreachable = (icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::HOST, mtu: 0 }, icmpv6::Message::DestinationUnreachable { code: icmpv6::unreachable::ADDRESS });
        script.inject(&report(&request, unreachable.0, unreachable.1));
        assert_eq!(socket.try_recv().unwrap().answer, Answer::Unreachable(Error::HostUnreachable));
        let too_big = (icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu: 1300 }, icmpv6::Message::PacketTooBig { mtu: 1300 });
        script.inject(&report(&request, too_big.0, too_big.1));
        assert_eq!(socket.try_recv().unwrap().answer, Answer::TooBig { mtu: 1300 });
        assert_eq!(drops(&script, DropReason::IcmpUnmatched), 0);
        // A socket that is closed takes nothing more.
        let id = socket.id();
        drop(socket);
        script.inject(&echo_reply(peer, local, id, 1, b""));
        script.inject(&report(&request, icmpv4::Message::TimeExceeded { code: 0 }, icmpv6::Message::TimeExceeded { code: 0 }));
        assert_eq!((drops(&script, DropReason::NoSocket), drops(&script, DropReason::IcmpUnmatched)), (2, 1));
        assert_eq!(script.stack.memory_used(), 0);
    }
}

#[test]
fn an_echo_socket_on_an_address_sends_from_it_and_takes_only_what_comes_to_it() {
    let mut script = Script::new();
    assert_eq!(script.stack.icmp_bind(Some(ip("192.0.2.1"))).unwrap_err(), Error::AddressNotAvailable);
    let socket = script.stack.icmp_bind(Some(Script::local_v4())).unwrap();
    socket.try_send(Script::peer_v4(), 9, Bytes::new()).unwrap();
    assert_eq!(echo(&mut script), (Script::local_v4(), Script::peer_v4(), false, socket.id(), 9, Vec::new()));
    assert_eq!(socket.try_send(Script::peer_v6(), 9, Bytes::new()), Err(Error::InvalidInput));
    // A large request goes in fragments, and so comes its answer.
    let data: Vec<u8> = (0..4000u32).map(|index| index as u8).collect();
    socket.try_send(Script::peer_v4(), 10, Bytes::from(data.clone())).unwrap();
    script.collect();
    let mut fragments = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        fragments.push(ipv4::Header::parse(&sent.bytes, true).unwrap());
    }
    assert_eq!(fragments.iter().map(|header| (header.fragment_offset, header.more_fragments)).collect::<Vec<_>>(), [(0, true), (1480, true), (2960, false)]);
    let answer = echo_reply(Script::peer_v4(), Script::local_v4(), socket.id(), 10, &data);
    for (index, start) in [20usize, 1500, 2980].into_iter().enumerate() {
        let mut header = Ip::new(Script::peer_v4(), Script::local_v4(), protocol::ICMP);
        header.id = 5;
        header.fragment_offset = start - 20;
        header.more_fragments = index < 2;
        script.inject(&header.build(&answer[start..(start + 1480).min(answer.len())]));
    }
    let reply = socket.try_recv().unwrap();
    assert_eq!((reply.seq, reply.answer), (10, Answer::Echo));
    assert!(reply.payload[..] == data[..]);
    script.expect_nothing();
}

#[test]
fn a_raw_socket_gets_a_copy_of_what_arrives_with_its_protocol() {
    let mut script = Script::new();
    // A protocol the stack knows nothing of.
    let sctp = script.stack.raw_bind(132).unwrap();
    let again = script.stack.raw_bind(132).unwrap();
    assert_eq!((sctp.protocol(), sctp.try_recv()), (132, Err(Error::WouldBlock)));
    let mut header = Ip::new(Script::peer_v4(), Script::local_v4(), 132);
    header.tos = 0x20;
    header.hop_limit = 33;
    let arriving = header.build(b"an association");
    script.inject(&arriving);
    script.expect_nothing();
    assert_eq!(script.stack.stats().dropped_total(), 0, "nobody is told that the protocol is unknown");
    for socket in [&sctp, &again] {
        let packet = socket.try_recv().unwrap();
        assert_eq!((packet.src, packet.dst, packet.protocol, packet.tos, packet.hop_limit), (Script::peer_v4(), Script::local_v4(), 132, 0x20, 33));
        assert_eq!((packet.interface, &packet.packet[..], packet.payload_at, &packet.payload()[..]), (script.interface.id(), &arriving[..], 20, &b"an association"[..]));
    }
    // The headers of an IPv6 packet end behind its extension headers.
    let mut header = Ip::new(Script::peer_v6(), Script::local_v6(), 132);
    header.extensions = Some((protocol::DESTINATION, vec![132, 0, 1, 4, 0, 0, 0, 0]));
    script.inject(&header.build(b"over six"));
    let packet = sctp.try_recv().unwrap();
    assert_eq!((packet.protocol, packet.payload_at, &packet.payload()[..]), (132, 48, &b"over six"[..]));
    drop(again);
    // A protocol the stack handles itself: the socket gets its copy, and the stack does
    // what it always does.
    let datagrams = script.stack.raw_bind(protocol::UDP).unwrap();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let datagram = udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:53".parse().unwrap(), b"for both");
    script.inject(&datagram);
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"for both");
    assert_eq!(&datagrams.try_recv().unwrap().packet[..], &datagram[..]);
    script.inject(&udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:54".parse().unwrap(), b"for nobody"));
    assert!(matches!(script.expect().transport, Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PORT, .. }, _)));
    assert_eq!(datagrams.try_recv().unwrap().payload().len(), 8 + 10);
    // What waits when the socket is closed is let go.
    script.inject(&datagram);
    drop((datagrams, socket));
    assert_eq!(script.stack.memory_used(), 0);
    script.sleep(Duration::from_secs(1));
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), 133).build(b"another protocol"));
    assert_eq!(drops(&script, DropReason::Protocol), 1);
    assert_eq!(sctp.try_recv(), Err(Error::WouldBlock));
}

#[test]
fn a_raw_socket_gets_an_ipv6_packet_longer_than_the_largest_block() {
    let mut script = Script::new();
    let socket = script.stack.raw_bind(132).unwrap();
    // A payload of 65,535 bytes: with its fixed header the packet is 65,575 bytes long.
    let arriving = Ip::new(Script::peer_v6(), Script::local_v6(), 132).build(&vec![3u8; 65_535]);
    script.inject(&arriving);
    let packet = socket.try_recv().unwrap();
    assert_eq!((packet.packet.len(), packet.payload_at, packet.payload().len()), (65_575, 40, 65_535));
    assert_eq!(&packet.packet[..], &arriving[..]);
    drop(packet);
    assert_eq!(script.stack.memory_used(), 0);
}

/// A hook that lets every packet pass as it is.
struct Passes;

impl Hook for Passes {}

#[test]
fn a_payload_longer_than_a_packet_holds_is_refused_with_hooks_and_without() {
    for hooked in [false, true] {
        let mut script = Script::new();
        if hooked {
            script.stack.set_hooks(vec![Arc::new(Passes)]);
        }
        let socket = script.stack.raw_bind(132).unwrap();
        // The length of an IPv4 packet counts its header; that of an IPv6 packet does not.
        for (peer, header, longest) in [(Script::peer_v4(), 20, 65_515), (Script::peer_v6(), 48, 65_535)] {
            assert_eq!(socket.try_send(None, peer, Bytes::from(vec![1u8; longest + 1])), Err(Error::MessageTooLong));
            socket.try_send(None, peer, Bytes::from(vec![1u8; longest])).unwrap();
            script.collect();
            let mut carried = 0;
            while let Some((_, sent)) = script.next_sent() {
                assert!(sent.bytes.len() <= 1500);
                carried += sent.bytes.len() - header;
            }
            assert_eq!(carried, longest, "the payload leaves in fragments, hooked: {hooked}");
        }
        assert_eq!(script.stack.memory_used(), 0);
    }
}

#[test]
fn at_the_memory_limit_sockets_take_nothing_more() {
    const LIMIT: u64 = 20_000;
    let mut script = Script::with_stack(Stack::builder([0; 32]).memory_limit(LIMIT), Interface::ip().any_address(true));
    let (peer, local) = (Script::peer_v4(), Script::local_v4());
    let raw = script.stack.raw_bind(132).unwrap();
    let echoes = script.stack.icmp_bind(None).unwrap();
    let pings = script.stack.pings().unwrap();
    echoes.try_send(peer, 1, Bytes::from_static(b"far")).unwrap();
    script.collect();
    let (_, request) = script.next_sent().unwrap();
    // Datagrams that nobody reads fill the memory of the stack.
    let datagrams = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let datagram = udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:53".parse().unwrap(), &[1u8; 1000]);
    while script.stack.memory_used() < LIMIT {
        script.inject(&datagram);
    }
    let used = script.stack.memory_used();
    assert!(used < LIMIT + 1200, "one datagram at most goes past the limit: {used}");
    // At the limit a copy of a packet, an echo message and an error are dropped as the
    // datagrams are.
    let arrivals = [
        Ip::new(peer, local, 132).build(b"an association"),
        echo_reply(peer, local, echoes.id(), 1, b"far"),
        echo_request(peer, ip("192.0.2.7"), 7, 1, b"anyone?"),
        packet::icmpv4(&Ip::new(ip("10.0.0.9"), local, protocol::ICMP), icmpv4::Message::TimeExceeded { code: 0 }, &request.bytes),
        datagram.clone(),
    ];
    for arriving in &arrivals {
        script.inject(arriving);
    }
    script.expect_nothing();
    assert_eq!((drops(&script, DropReason::MemoryLimit), script.stack.memory_used()), (5, used));
    assert_eq!((raw.try_recv(), echoes.try_recv(), pings.try_recv()), (Err(Error::WouldBlock), Err(Error::WouldBlock), Err(Error::WouldBlock)));
    // Below it they are taken again.
    while datagrams.try_recv().is_ok() {}
    for arriving in &arrivals {
        script.inject(arriving);
    }
    assert_eq!(&raw.try_recv().unwrap().payload()[..], b"an association");
    assert_eq!(echoes.try_recv().unwrap().answer, Answer::Echo);
    assert_eq!(echoes.try_recv().unwrap().answer, Answer::HopsExceeded);
    assert_eq!(&pings.try_recv().unwrap().payload[..], b"anyone?");
    assert_eq!(&datagrams.try_recv().unwrap().payload[..], &[1u8; 1000][..]);
    assert_eq!(drops(&script, DropReason::MemoryLimit), 5);
}

#[test]
fn a_raw_socket_sends_behind_a_header_of_the_stack_or_of_its_own() {
    let mut script = Script::new();
    let socket = script.stack.raw_bind(132).unwrap();
    socket.set_tos(0x08);
    socket.set_hop_limit(9);
    for (peer, local) in [(Script::peer_v4(), Script::local_v4()), (Script::peer_v6(), Script::local_v6())] {
        socket.try_send(None, peer, Bytes::from_static(b"a chunk")).unwrap();
        script.collect();
        let packet = script.expect();
        assert_eq!((packet.src, packet.dst, packet.protocol, packet.tos, packet.hop_limit, &packet.payload[..]), (local, peer, 132, 0x08, 9, &b"a chunk"[..]));
    }
    // From an address the application names.
    socket.try_send(Some(ip("10.0.0.1")), Script::peer_v4(), Bytes::new()).unwrap();
    script.collect();
    assert_eq!(script.expect().src, ip("10.0.0.1"));
    // A payload that is longer than the link takes goes in fragments.
    socket.try_send(None, Script::peer_v4(), Bytes::from(vec![7u8; 3000])).unwrap();
    script.collect();
    let mut sizes = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        sizes.push(sent.bytes.len());
    }
    assert_eq!(sizes, [1500, 1500, 60]);
    // A whole packet of the application's making goes where its header says, with the
    // checksum of the header filled in and nothing else touched.
    let mut header = Ip::new(ip("10.0.0.1"), ip("203.0.113.5"), 132);
    header.id = 0x4242;
    header.hop_limit = 3;
    let mut whole = header.build(b"made by hand");
    whole[10..12].copy_from_slice(&[0, 0]);
    socket.try_send_packet(Bytes::from(whole)).unwrap();
    script.collect();
    let packet = script.expect();
    assert_eq!((packet.src, packet.dst, packet.id, packet.hop_limit, &packet.payload[..]), (ip("10.0.0.1"), ip("203.0.113.5"), 0x4242, 3, &b"made by hand"[..]));
    let v6 = Ip::new(ip("fd00::1"), ip("2001:db8::5"), 132).build(b"made by hand");
    socket.try_send_packet(Bytes::from(v6.clone())).unwrap();
    script.collect();
    let (_, sent) = script.next_sent().unwrap();
    assert_eq!(sent.bytes, v6);
    assert_eq!(ipv6::Header::parse(&sent.bytes).unwrap().next_header, 132);
    // What is no packet, or not as long as it says, is refused; so is one the link does
    // not take.
    assert_eq!(socket.try_send_packet(Bytes::from_static(b"\x45\x00")), Err(Error::InvalidInput));
    assert_eq!(socket.try_send_packet(Bytes::from_static(b"\x10\x00\x00\x00")), Err(Error::InvalidInput));
    let mut long = Ip::new(ip("10.0.0.1"), ip("203.0.113.5"), 132).build(b"data");
    long.extend_from_slice(b"more than it says");
    assert_eq!(socket.try_send_packet(Bytes::from(long)), Err(Error::InvalidInput));
    assert_eq!(socket.try_send_packet(Bytes::from(Ip::new(ip("10.0.0.1"), ip("203.0.113.5"), 132).build(&[0u8; 1481]))), Err(Error::MessageTooLong));
    // Between sockets of one stack.
    let mut to_self = Ip::new(ip("10.0.0.1"), ip("10.0.0.1"), 132).build(b"to myself");
    to_self[10..12].copy_from_slice(&[0, 0]);
    socket.try_send_packet(Bytes::from(to_self)).unwrap();
    assert_eq!(&socket.try_recv().unwrap().payload()[..], b"to myself");
    assert_eq!(script.stack.memory_used(), 0);
    script.expect_nothing();
}
