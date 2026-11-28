//! The IP layer and ICMP, packet by packet.

use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::{icmpv4, icmpv6, ipv4, ipv6, protocol};
use tcpip::{DropReason, Error, Interface, Offload, Received, Route};
use tcpip_sim::Script;
use tcpip_sim::packet::{Ip, Transport, echo_request, icmpv4 as build_icmpv4, icmpv6 as build_icmpv6, udp};
use xtun_wire::Checksum;

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

#[test]
fn an_echo_request_is_answered_with_its_data() {
    for (peer, local) in [(Script::peer_v4(), Script::local_v4()), (Script::peer_v6(), Script::local_v6())] {
        let mut script = Script::new();
        script.inject(&echo_request(peer, local, 0x1234, 7, b"the data of the request"));
        let reply = script.expect();
        assert_eq!((reply.src, reply.dst, reply.hop_limit), (local, peer, 64));
        match reply.transport {
            Transport::Icmpv4(message, data) => {
                assert_eq!(message, icmpv4::Message::EchoReply { id: 0x1234, seq: 7 });
                assert_eq!(data, b"the data of the request");
            }
            Transport::Icmpv6(message, data) => {
                assert_eq!(message, icmpv6::Message::EchoReply { id: 0x1234, seq: 7 });
                assert_eq!(data, b"the data of the request");
            }
            other => panic!("{other:?}"),
        }
        script.expect_nothing();
        assert_eq!(script.stack.stats().dropped_total(), 0);
        assert_eq!(script.stack.memory_used(), 0, "what was sent is no longer counted");
        let traffic = script.interface.traffic();
        assert_eq!((traffic.rx_packets, traffic.tx_packets), (1, 1));
        assert_eq!(traffic.rx_bytes, traffic.tx_bytes);
    }
}

#[test]
fn a_frame_that_was_handed_over_is_answered_from_its_own_memory() {
    let script = Script::new();
    let data = vec![0xa5u8; 1200];
    let request = Bytes::from(echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, &data));
    let (start, end) = (request.as_ptr() as usize, request.as_ptr() as usize + request.len());
    script.port.input(script.now(), [Received::owned(request)]);
    let mut seen = Vec::new();
    script.port.output(script.now(), &mut |packets| {
        for packet in packets {
            assert_eq!(packet.body.len(), 1);
            let at = packet.body[0].as_ptr() as usize;
            assert!(start <= at && at + packet.body[0].len() <= end, "the data of the reply lies in the memory of the request");
            seen.push(packet.body[0].len());
        }
    });
    assert_eq!(seen, [1200]);
}

#[test]
fn a_frame_that_was_lent_is_answered_from_a_copy() {
    let mut script = Script::new();
    let request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, &[7u8; 3000]);
    // The interface takes packets of up to 1500 bytes; this one arrives over the limit of what
    // it sends, so the reply leaves in fragments.
    script.inject(&request);
    let mut sizes = Vec::new();
    while let Some((_, fragment)) = script.next_sent() {
        sizes.push(fragment.bytes.len());
    }
    assert_eq!((sizes, drops(&script, DropReason::TooBig)), (vec![1500, 1500, 68], 0));
    script.interface.set_mtu(9000).unwrap();
    script.inject(&request);
    let sent = script.next_sent().unwrap().1;
    assert_eq!(sent.pieces, 2, "3000 bytes fill a block of 2 KiB and part of another");
    let Transport::Icmpv4(_, data) = sent.parse().transport else { panic!() };
    assert_eq!(data, [7u8; 3000]);
}

#[test]
fn wrong_checksums_are_dropped() {
    let mut script = Script::new();
    let mut request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data");
    request[8] ^= 1;
    script.inject(&request);
    assert_eq!(drops(&script, DropReason::IpChecksum), 1);
    let mut request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data");
    *request.last_mut().unwrap() ^= 1;
    script.inject(&request);
    assert_eq!(drops(&script, DropReason::TransportChecksum), 1);
    let mut request = echo_request(Script::peer_v6(), Script::local_v6(), 1, 1, b"data");
    *request.last_mut().unwrap() ^= 1;
    script.inject(&request);
    assert_eq!(drops(&script, DropReason::TransportChecksum), 2);
    script.expect_nothing();
    // A device that has checked the checksum is believed.
    script.inject_all([Received { checksum: Checksum::Valid, ..Received::borrowed(&request) }]);
    assert!(matches!(script.expect().transport, Transport::Icmpv6(icmpv6::Message::EchoReply { .. }, _)));
}

#[test]
fn packets_that_cannot_be_are_dropped() {
    let mut script = Script::new();
    let request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data");
    script.inject(&[]);
    script.inject(&[0x55; 40]);
    script.inject(&request[..19]);
    script.inject(&request[..request.len() - 1]);
    let request6 = echo_request(Script::peer_v6(), Script::local_v6(), 1, 1, b"data");
    script.inject(&request6[..39]);
    script.inject(&request6[..request6.len() - 1]);
    assert_eq!(drops(&script, DropReason::IpHeader), 6);
    // The ICMP header itself cut short.
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), protocol::ICMP).build(&[8, 0, 0]));
    script.inject(&Ip::new(Script::peer_v6(), Script::local_v6(), protocol::ICMPV6).build(&[128, 0, 0]));
    assert_eq!(drops(&script, DropReason::TransportHeader), 2);
    script.expect_nothing();
}

#[test]
fn bytes_behind_a_packet_are_ignored() {
    let mut script = Script::new();
    let mut request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data");
    request.extend_from_slice(&[0xee; 6]);
    script.inject(&request);
    let Transport::Icmpv4(_, data) = script.expect().transport else { panic!() };
    assert_eq!(data, b"data");
}

#[test]
fn sources_that_cannot_be_are_dropped() {
    let mut script = Script::new();
    for src in ["255.255.255.255", "224.0.0.1", "127.0.0.1", "ff02::1", "::1"] {
        let src: IpAddr = src.parse().unwrap();
        let dst = if src.is_ipv4() { Script::local_v4() } else { Script::local_v6() };
        script.inject(&echo_request(src, dst, 1, 1, b""));
    }
    assert_eq!(drops(&script, DropReason::IpSource), 5);
    let mut routed = Ip::new(Script::peer_v4(), Script::local_v4(), protocol::ICMP);
    routed.options = vec![131, 7, 4, 10, 0, 0, 9, 0];
    script.inject(&build_icmpv4(&routed, icmpv4::Message::EchoRequest { id: 1, seq: 1 }, b""));
    assert_eq!(drops(&script, DropReason::SourceRoute), 1);
    script.expect_nothing();
}

#[test]
fn packets_for_other_hosts_are_dropped_unless_the_interface_takes_all() {
    let mut script = Script::new();
    script.inject(&echo_request(Script::peer_v4(), "10.0.0.9".parse().unwrap(), 1, 1, b""));
    script.inject(&echo_request(Script::peer_v6(), "fd00::9".parse().unwrap(), 1, 1, b""));
    assert_eq!(drops(&script, DropReason::NotLocal), 2);
    script.expect_nothing();

    let mut script = Script::with(Interface::ip().any_address(true));
    script.inject(&echo_request(Script::peer_v4(), "93.184.216.34".parse().unwrap(), 1, 1, b""));
    script.inject(&echo_request(Script::peer_v6(), "2001:db8::9".parse().unwrap(), 1, 1, b""));
    assert_eq!((drops(&script, DropReason::NotLocal), drops(&script, DropReason::NoSocket)), (0, 2));
    // Its own addresses are still answered.
    script.inject(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b""));
    assert!(matches!(script.expect().transport, Transport::Icmpv4(icmpv4::Message::EchoReply { .. }, _)));
    script.expect_nothing();
}

#[test]
fn a_protocol_that_nothing_takes_is_reported() {
    let mut script = Script::new();
    let packet = Ip::new(Script::peer_v4(), Script::local_v4(), 99).build(b"whatever protocol 99 carries");
    script.inject(&packet);
    let error = script.expect();
    assert_eq!((error.src, error.dst), (Script::local_v4(), Script::peer_v4()));
    let Transport::Icmpv4(message, quote) = error.transport else { panic!() };
    assert_eq!(message, icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PROTOCOL, mtu: 0 });
    assert_eq!(quote, packet, "the error quotes the packet it is about");

    let mut ip = Ip::new(Script::peer_v6(), Script::local_v6(), 99);
    // Destination options of padding in front, so that the byte that names protocol 99 lies
    // in the extension header.
    ip.extensions = Some((protocol::DESTINATION, vec![99, 0, 1, 4, 0, 0, 0, 0]));
    let packet = ip.build(b"whatever protocol 99 carries");
    script.inject(&packet);
    let error = script.expect();
    let Transport::Icmpv6(message, quote) = error.transport else { panic!() };
    assert_eq!(message, icmpv6::Message::ParameterProblem { code: ipv6::PROBLEM_NEXT_HEADER, pointer: 40 });
    assert_eq!(quote, packet);
    assert_eq!(drops(&script, DropReason::Protocol), 2);
}

#[test]
fn an_error_quotes_no_more_than_its_limit() {
    let mut script = Script::new();
    script.interface.set_mtu(9000).unwrap();
    let packet = Ip::new(Script::peer_v4(), Script::local_v4(), 99).build(&[3u8; 2000]);
    script.inject(&packet);
    let (_, sent) = script.next_sent().unwrap();
    assert_eq!(sent.bytes.len(), 576);
    let Transport::Icmpv4(_, quote) = sent.parse().transport else { panic!() };
    assert_eq!(quote, packet[..576 - 28]);
    let packet = Ip::new(Script::peer_v6(), Script::local_v6(), 99).build(&[3u8; 2000]);
    script.inject(&packet);
    let (_, sent) = script.next_sent().unwrap();
    assert_eq!(sent.bytes.len(), 1280);
}

#[test]
fn errors_are_not_sent_about_errors_or_to_many() {
    let mut script = Script::new();
    // An ICMP error of a kind nothing handles yet, about nothing: no error about it.
    let error = build_icmpv4(&Ip::new(Script::peer_v4(), Script::local_v4(), protocol::ICMP), icmpv4::Message::TimeExceeded { code: 0 }, &[0; 28]);
    script.inject(&error);
    let error = build_icmpv6(&Ip::new(Script::peer_v6(), Script::local_v6(), protocol::ICMPV6), icmpv6::Message::TimeExceeded { code: 0 }, &[0; 48]);
    script.inject(&error);
    assert_eq!(drops(&script, DropReason::IcmpUnmatched), 2);
    // A packet to the broadcast address of the link, or to all hosts.
    script.inject(&Ip::new(Script::peer_v4(), "10.0.0.255".parse().unwrap(), 99).build(b"x"));
    script.inject(&Ip::new(Script::peer_v4(), "255.255.255.255".parse().unwrap(), 99).build(b"x"));
    script.inject(&Ip::new(Script::peer_v4(), "224.0.0.1".parse().unwrap(), 99).build(b"x"));
    script.inject(&Ip::new(Script::peer_v6(), "ff02::1".parse().unwrap(), 99).build(b"x"));
    // A sender nobody can answer.
    script.inject(&Ip::new("0.0.0.0".parse().unwrap(), Script::local_v4(), 99).build(b"x"));
    script.inject(&Ip::new("::".parse().unwrap(), Script::local_v6(), 99).build(b"x"));
    assert_eq!(drops(&script, DropReason::Protocol), 6);
    script.expect_nothing();
}

#[test]
fn echo_requests_to_many_are_answered_only_over_ipv6() {
    let mut script = Script::new();
    script.inject(&echo_request(Script::peer_v4(), "10.0.0.255".parse().unwrap(), 1, 1, b""));
    script.inject(&echo_request(Script::peer_v4(), "224.0.0.1".parse().unwrap(), 1, 1, b""));
    script.expect_nothing();
    assert_eq!(drops(&script, DropReason::NoSocket), 2);
    script.inject(&echo_request(Script::peer_v6(), "ff02::1".parse().unwrap(), 1, 1, b"all nodes"));
    let reply = script.expect();
    assert_eq!((reply.src, reply.dst), (Script::local_v6(), Script::peer_v6()), "the answer comes from an address of the interface");
}

#[test]
fn one_sender_gets_one_error_a_second() {
    let mut script = Script::new();
    let packet = Ip::new(Script::peer_v4(), Script::local_v4(), 99).build(b"x");
    script.inject(&packet);
    script.inject(&packet);
    script.sleep(Duration::from_millis(999));
    script.inject(&packet);
    assert!(script.next_sent().is_some());
    script.expect_nothing();
    assert_eq!(drops(&script, DropReason::IcmpRateLimit), 2);
    script.sleep(Duration::from_millis(1));
    script.inject(&packet);
    let (at, _) = script.next_sent().unwrap();
    assert_eq!(at.as_millis(), 1000);
    // Another sender is not held back by the first.
    script.inject(&Ip::new("10.0.0.3".parse().unwrap(), Script::local_v4(), 99).build(b"x"));
    assert!(script.next_sent().is_some());
}

#[test]
fn extension_headers_are_walked_before_delivery() {
    let mut script = Script::new();
    let mut ip = Ip::new(Script::peer_v6(), Script::local_v6(), protocol::ICMPV6);
    ip.extensions = Some((protocol::HOP_BY_HOP, vec![protocol::DESTINATION, 0, 1, 4, 0, 0, 0, 0, protocol::ICMPV6, 0, 1, 4, 0, 0, 0, 0]));
    script.inject(&build_icmpv6(&ip, icmpv6::Message::EchoRequest { id: 5, seq: 6 }, b"behind two headers"));
    let Transport::Icmpv6(message, data) = script.expect().transport else { panic!() };
    assert_eq!((message, &data[..]), (icmpv6::Message::EchoReply { id: 5, seq: 6 }, &b"behind two headers"[..]));

    // An option that asks for an error when it is not known.
    ip.extensions = Some((protocol::DESTINATION, vec![protocol::ICMPV6, 0, 0x9e, 4, 0, 0, 0, 0]));
    let packet = build_icmpv6(&ip, icmpv6::Message::EchoRequest { id: 5, seq: 6 }, b"");
    script.inject(&packet);
    let Transport::Icmpv6(message, quote) = script.expect().transport else { panic!() };
    assert_eq!(message, icmpv6::Message::ParameterProblem { code: ipv6::PROBLEM_OPTION, pointer: 42 });
    assert_eq!(quote, packet);
    // An option that asks for silence.
    ip.extensions = Some((protocol::DESTINATION, vec![protocol::ICMPV6, 0, 0x5e, 4, 0, 0, 0, 0]));
    script.inject(&build_icmpv6(&ip, icmpv6::Message::EchoRequest { id: 5, seq: 6 }, b""));
    script.expect_nothing();
    assert_eq!(drops(&script, DropReason::ExtensionHeader), 2);
    // A packet with nothing behind its headers is taken and that is all.
    script.inject(&Ip::new(Script::peer_v6(), Script::local_v6(), protocol::NO_NEXT).build(b""));
    script.expect_nothing();
    assert_eq!(script.stack.stats().dropped_total(), 2);
}

#[test]
fn a_packet_from_the_stack_to_itself_never_reaches_the_device() {
    let mut script = Script::new();
    // The answer to a request that claims to come from the stack's own address goes to the
    // stack itself, where nothing waits for it.
    script.inject(&echo_request(Script::local_v4(), Script::local_v4(), 1, 1, b"to myself"));
    script.inject(&echo_request(Script::local_v6(), Script::local_v6(), 1, 1, b"to myself"));
    script.expect_nothing();
    assert_eq!(drops(&script, DropReason::NoSocket), 2);
    assert_eq!(script.stack.stats().dropped_total(), 2);
    assert_eq!(script.interface.traffic().tx_packets, 0);
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn replies_follow_the_routes() {
    let script = Script::new();
    let other = script.stack.add_interface(Interface::ip().ports(2)).unwrap();
    other.add_address("192.168.7.1/24".parse().unwrap()).unwrap();
    script.stack.add_route("172.16.0.0/12".parse().unwrap(), Route::through(&other).via("192.168.7.254".parse().unwrap())).unwrap();
    let (interface, next_hop, src) = script.stack.route("172.16.5.5".parse().unwrap()).unwrap();
    assert_eq!((interface.id(), next_hop.to_string(), src.to_string()), (other.id(), "192.168.7.254".into(), "192.168.7.1".into()));
    let (interface, next_hop, src) = script.stack.route("192.168.7.9".parse().unwrap()).unwrap();
    assert_eq!((interface.id(), next_hop.to_string(), src.to_string()), (other.id(), "192.168.7.9".into(), "192.168.7.1".into()));
    let (interface, _, src) = script.stack.route("8.8.8.8".parse().unwrap()).unwrap();
    assert_eq!((interface.id(), src), (script.interface.id(), Script::local_v4()));
    let (interface, next_hop, src) = script.stack.route(Script::local_v4()).unwrap();
    assert_eq!((interface.id(), next_hop, src), (script.stack.loopback().id(), Script::local_v4(), Script::local_v4()));
    let (interface, ..) = script.stack.route("127.9.9.9".parse().unwrap()).unwrap();
    assert_eq!(interface.id(), script.stack.loopback().id());

    // A request that arrives on the second port of the other interface is answered there.
    let port = other.port(1);
    port.input(script.now(), [Received::borrowed(&echo_request("172.16.5.5".parse().unwrap(), "192.168.7.1".parse().unwrap(), 1, 1, b""))]);
    assert_eq!((other.port(0).waiting(), port.waiting(), script.port.waiting()), (0, 1, 0));
    script.stack.remove_route("172.16.0.0/12".parse().unwrap()).unwrap();
    assert_eq!(script.stack.route("172.16.5.5".parse().unwrap()).unwrap().0.id(), script.interface.id());
    assert_eq!(script.stack.remove_route("172.16.0.0/12".parse().unwrap()), Err(Error::InvalidInput));
}

#[test]
fn a_stack_without_a_route_says_so() {
    let stack = tcpip::Stack::builder([0; 32]).build(tcpip::Instant::ZERO);
    assert_eq!(stack.route("8.8.8.8".parse().unwrap()).err(), Some(Error::NetworkUnreachable));
    let interface = stack.add_interface(Interface::ip()).unwrap();
    stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
    assert_eq!(stack.route("8.8.8.8".parse().unwrap()).err(), Some(Error::AddressNotAvailable), "an interface without an address has nothing to send from");
    interface.add_address("10.9.0.1/16".parse().unwrap()).unwrap();
    assert_eq!(stack.route("8.8.8.8".parse().unwrap()).unwrap().2.to_string(), "10.9.0.1");
    assert_eq!(stack.add_route("::/0".parse().unwrap(), Route::through(&interface).via("10.9.0.2".parse().unwrap())), Err(Error::InvalidInput));
}

#[test]
fn addresses_come_and_go() {
    let mut script = Script::new();
    assert_eq!(script.interface.add_address("10.0.0.1/24".parse().unwrap()), Err(Error::AddressInUse));
    for wrong in ["0.0.0.0/8", "224.0.0.5/24", "10.5.0.255/24", "ff02::5/64", "::/64"] {
        assert_eq!(script.interface.add_address(wrong.parse().unwrap()), Err(Error::AddressNotAvailable), "{wrong}");
    }
    script.interface.add_address("10.5.0.7/24".parse().unwrap()).unwrap();
    assert_eq!(script.interface.addresses().len(), 3);
    script.inject(&echo_request("10.5.0.9".parse().unwrap(), "10.5.0.7".parse().unwrap(), 1, 1, b""));
    let reply = script.expect();
    assert_eq!(reply.src.to_string(), "10.5.0.7");
    script.interface.remove_address("10.5.0.7".parse().unwrap()).unwrap();
    assert_eq!(script.interface.remove_address("10.5.0.7".parse().unwrap()), Err(Error::AddressNotAvailable));
    script.inject(&echo_request("10.5.0.9".parse().unwrap(), "10.5.0.7".parse().unwrap(), 1, 1, b""));
    script.expect_nothing();
    assert_eq!(drops(&script, DropReason::NotLocal), 1);
    assert_eq!(script.stack.add_interface(Interface::ip().mtu(67)).err(), Some(Error::InvalidInput));
    assert_eq!(script.stack.add_interface(Interface::ip().ports(0)).err(), Some(Error::InvalidInput));
    assert_eq!(script.interface.set_mtu(70_000), Err(Error::InvalidInput));
}

#[test]
fn an_interface_that_is_removed_takes_its_addresses_and_routes_with_it() {
    let script = Script::new();
    let other = script.stack.add_interface(Interface::ip()).unwrap();
    other.add_address("192.168.7.1/24".parse().unwrap()).unwrap();
    script.stack.add_route("172.16.0.0/12".parse().unwrap(), Route::through(&other).via("192.168.7.254".parse().unwrap())).unwrap();
    let port = other.port(0);
    other.remove().unwrap();
    assert_eq!(other.remove(), Err(Error::Closed));
    assert_eq!(script.stack.loopback().remove(), Err(Error::InvalidInput));
    assert!(port.is_removed() && !script.port.is_removed());
    // What went through it takes the routes that are left.
    assert_eq!(script.stack.route("172.16.5.5".parse().unwrap()).unwrap().0.id(), script.interface.id());
    assert_eq!(script.stack.route("192.168.7.9".parse().unwrap()).unwrap().0.id(), script.interface.id());
    assert_eq!(script.stack.remove_route("172.16.0.0/12".parse().unwrap()), Err(Error::InvalidInput));
    assert_eq!(script.stack.add_route("172.16.0.0/12".parse().unwrap(), Route::through(&other)), Err(Error::InvalidInput));
    // It has nothing, takes nothing, and its address is free for another interface.
    assert_eq!((other.addresses(), other.mtu(), other.ports()), (Vec::new(), 0, 0));
    assert_eq!(other.add_address("192.168.8.1/24".parse().unwrap()), Err(Error::Closed));
    assert_eq!(script.stack.capture(&other).err(), Some(Error::Closed));
    script.interface.add_address("192.168.7.1/24".parse().unwrap()).unwrap();
    // What its device still reads goes nowhere.
    port.input(script.now(), [Received::borrowed(&echo_request("192.168.7.9".parse().unwrap(), "192.168.7.1".parse().unwrap(), 1, 1, b""))]);
    assert_eq!((drops(&script, DropReason::InterfaceRemoved), port.waiting(), script.port.waiting()), (1, 0, 0));
    // No other interface gets its number.
    assert_eq!(script.stack.add_interface(Interface::ip()).unwrap().id(), other.id() + 1);
}

#[test]
fn an_interface_that_is_removed_drops_what_waits_in_its_ports_and_wakes_whoever_waits() {
    let script = Script::new();
    let now = script.now();
    // One answer is on its way to the device, two wait behind it in its lane.
    let requests: Vec<Vec<u8>> = (0..3).map(|seq| ask(2, seq)).collect();
    script.port.input(now, [Received::borrowed(&requests[0])]);
    let batch = script.port.take(now).expect("the first answer");
    let one = script.stack.memory_used();
    script.port.input(now, requests[1..].iter().map(|request| Received::borrowed(request)));
    let ((outlet_woken, outlet_waker), (port_woken, port_waker)) = (Woken::new(), Woken::new());
    let (mut outlet_cx, mut port_cx) = (std::task::Context::from_waker(&outlet_waker), std::task::Context::from_waker(&port_waker));
    let mut outlet = script.port.outlet();
    assert!(outlet.poll_ready(&mut outlet_cx).is_pending());
    assert!(script.port.poll_output(&mut port_cx).is_pending());
    script.interface.remove().unwrap();
    // The two that waited are dropped; the one the device has stays counted until it is
    // let go.
    assert_eq!((drops(&script, DropReason::InterfaceRemoved), script.port.waiting(), script.stack.memory_used()), (2, 0, one));
    // Whoever waited is woken, and finds the port removed.
    assert_eq!((outlet_woken.times(), port_woken.times()), (1, 1));
    assert!(script.port.is_removed());
    assert!(outlet.poll_ready(&mut outlet_cx).is_ready());
    assert!(script.port.poll_output(&mut port_cx).is_ready());
    assert!(outlet.take(now).is_none());
    drop(batch);
    drop(outlet);
    assert_eq!((script.stack.memory_used(), script.stack.stats().traffic().tx_packets), (0, 1));
}

#[test]
fn the_source_of_a_packet_is_chosen_by_its_destination() {
    let script = Script::new();
    script.interface.add_address("fe80::1/64".parse().unwrap()).unwrap();
    script.interface.add_address("10.0.0.77/24".parse().unwrap()).unwrap();
    script.interface.add_address("192.168.1.1/24".parse().unwrap()).unwrap();
    let source = |dst: &str| script.stack.route(dst.parse().unwrap()).unwrap().2.to_string();
    assert_eq!(source("fe80::99"), "fe80::1", "a link-local destination is reached from the link-local address");
    assert_eq!(source("2001:db8::1"), "fd00::1", "a global one from the address of the widest scope");
    assert_eq!(source("192.168.1.50"), "192.168.1.1", "the address that shares the most bits");
    assert_eq!(source("10.0.0.64"), "10.0.0.77");
    assert_eq!(source("10.0.0.2"), "10.0.0.1");
}

#[test]
fn packets_leave_in_batches_in_order() {
    let script = Script::new();
    let requests: Vec<Vec<u8>> = (0..150u16).map(|seq| echo_request(Script::peer_v4(), Script::local_v4(), 9, seq, b"")).collect();
    assert_eq!(script.port.waiting(), 0);
    script.port.input(script.now(), requests.iter().map(|request| Received::borrowed(request)));
    assert_eq!(script.port.waiting(), 150);
    let mut batches = Vec::new();
    let mut seqs = Vec::new();
    script.port.output(script.now(), &mut |packets| {
        batches.push(packets.len());
        for packet in packets {
            seqs.push(u16::from_be_bytes([packet.head[26], packet.head[27]]));
        }
    });
    assert_eq!(batches, [64, 64, 22]);
    assert_eq!(seqs, (0..150).collect::<Vec<u16>>());
    assert_eq!((script.port.waiting(), script.stack.memory_used()), (0, 0));
    assert_eq!(script.interface.traffic().tx_packets, 150);
}

/// An echo request to the stack from the host `10.0.0.<host>`.
fn ask(host: u8, seq: u16) -> Vec<u8> {
    echo_request(format!("10.0.0.{host}").parse().unwrap(), Script::local_v4(), 9, seq, b"")
}

/// Whom the answers of a batch go to, as the last byte of the address, and the sequence
/// numbers they answer.
fn answers(batch: &tcpip::Outgoing) -> Vec<(u8, u16)> {
    batch.packets().iter().map(|packet| (packet.head[19], u16::from_be_bytes([packet.head[26], packet.head[27]]))).collect()
}

#[test]
fn a_batch_holds_its_lanes_until_it_is_dropped() {
    let script = Script::new();
    let now = script.now();
    // A hundred answers to one host wait in one lane.
    let requests: Vec<Vec<u8>> = (0..100).map(|seq| ask(2, seq)).collect();
    script.port.input(now, requests.iter().map(|request| Received::borrowed(request)));
    let first = script.port.take(now).expect("packets wait");
    assert_eq!(answers(&first), (0..64).map(|seq| (2, seq)).collect::<Vec<_>>());
    assert_eq!(script.port.waiting(), 36);
    // The rest waits behind the batch: nobody takes it before the device has the batch.
    assert!(script.port.take(now).is_none());
    // The answers to other hosts wait in other lanes, and are taken past the one that is
    // held, in the order in which they came.
    let requests: Vec<Vec<u8>> = (3..40).map(|host| ask(host, 1000 + u16::from(host))).collect();
    script.port.input(now, requests.iter().map(|request| Received::borrowed(request)));
    let second = script.port.take(now).expect("the answers to other hosts");
    let others = answers(&second);
    assert!(others.len() >= 30 && others.iter().all(|(host, _)| *host != 2), "{others:?}");
    assert!(others.windows(2).all(|pair| pair[0].1 < pair[1].1), "{others:?}");
    drop(second);
    assert!(script.port.take(now).is_none(), "the lane of the first batch is still held");
    assert_eq!(script.interface.traffic().tx_packets, others.len() as u64, "a batch that is dropped has gone to the device");
    drop(first);
    let third = script.port.take(now).expect("what waited behind the first batch");
    let rest = answers(&third);
    assert_eq!(rest.iter().filter(|(host, _)| *host == 2).map(|(_, seq)| *seq).collect::<Vec<_>>(), (64..100).collect::<Vec<_>>());
    assert_eq!(others.len() + rest.len(), 37 + 36);
    drop(third);
    assert_eq!((script.port.waiting(), script.stack.memory_used()), (0, 0));
    assert_eq!(script.interface.traffic().tx_packets, 137);
}

#[test]
fn packets_of_many_lanes_leave_in_the_order_they_came() {
    let script = Script::new();
    let requests: Vec<Vec<u8>> = (0..60u16).map(|seq| ask(2 + (seq % 20) as u8, seq)).collect();
    script.port.input(script.now(), requests.iter().map(|request| Received::borrowed(request)));
    let batch = script.port.take(script.now()).expect("packets wait");
    assert_eq!(answers(&batch), (0..60u16).map(|seq| (2 + (seq % 20) as u8, seq)).collect::<Vec<_>>());
}

/// A waker that counts how often it wakes.
struct Woken(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Woken {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Woken {
    fn new() -> (std::sync::Arc<Woken>, std::task::Waker) {
        let woken = std::sync::Arc::new(Woken(std::sync::atomic::AtomicUsize::new(0)));
        (woken.clone(), std::task::Waker::from(woken))
    }

    fn times(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[test]
fn what_comes_from_no_address_is_answered_by_nobody() {
    let mut script = Script::with(Interface::ip().any_address(true));
    // An echo request: there is nobody to answer.
    script.inject(&echo_request("0.0.0.0".parse().unwrap(), Script::local_v4(), 1, 1, b"hello"));
    script.inject(&echo_request("::".parse().unwrap(), Script::local_v6(), 1, 1, b"hello"));
    script.expect_nothing();
    // A SYN, and a datagram over IPv6: no connection, no socket and no error.
    let _listener = script.stack.tcp_listen(tcpip::Local::Port(80), tcpip::ListenOptions::default()).unwrap();
    let mut syn = tcpip_sim::packet::Tcp::new("[::]:4000".parse().unwrap(), "[fd00::1]:80".parse().unwrap());
    syn.flags = tcpip::wire::tcp::Flags::SYN;
    script.inject(&syn.build());
    let socket = script.stack.udp_bind(tcpip::Local::Port(53), tcpip::UdpOptions::default()).unwrap();
    script.inject(&udp("[::]:4000".parse().unwrap(), "[fd00::1]:53".parse().unwrap(), b"from nowhere"));
    script.expect_nothing();
    assert_eq!((drops(&script, DropReason::IpSource), script.stack.connection_count()), (4, 0));
    assert_eq!(socket.try_recv().err(), Some(Error::WouldBlock));
    // A host that has no address yet asks for one over IPv4 from none.
    let dhcp = script.stack.udp_bind(tcpip::Local::Port(67), tcpip::UdpOptions::default()).unwrap();
    script.inject(&udp("0.0.0.0:68".parse().unwrap(), "10.0.0.1:67".parse().unwrap(), b"discover"));
    assert_eq!(&dhcp.try_recv().unwrap().payload[..], b"discover");
}

#[test]
fn a_router_that_says_a_fragment_was_too_big_is_heard() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(tcpip::Local::Port(5000), tcpip::UdpOptions::default()).unwrap();
    let peer = "[2001:db8::7]:9".parse().unwrap();
    socket.try_send(&[tcpip::Datagram::to(peer, Bytes::from(vec![1u8; 3000]))]).unwrap();
    script.collect();
    let (_, first) = script.next_sent().unwrap();
    while script.next_sent().is_some() {}
    assert_eq!(first.bytes[6], protocol::FRAGMENT, "the datagram went in fragments");
    // A router on the way takes no more than 1280 bytes, and quotes the first fragment.
    let error = build_icmpv6(&Ip::new("fd00::9".parse().unwrap(), Script::local_v6(), protocol::ICMPV6), icmpv6::Message::PacketTooBig { mtu: 1280 }, &first.bytes[..1232]);
    script.inject(&error);
    assert_eq!(drops(&script, DropReason::IcmpUnmatched), 0);
    socket.try_send(&[tcpip::Datagram::to(peer, Bytes::from(vec![1u8; 3000]))]).unwrap();
    script.collect();
    while let Some((_, sent)) = script.next_sent() {
        assert!(sent.bytes.len() <= 1280, "{}", sent.bytes.len());
    }
}

#[test]
fn a_fragment_the_stack_sends_itself_wakes_whoever_sleeps_until_the_next_timer() {
    let script = Script::new();
    let socket = script.stack.raw_bind(132).unwrap();
    let (woken, waker) = Woken::new();
    script.stack.watch_timer(&waker);
    assert_eq!(script.stack.next_timer(), None);
    let mut header = Ip::new(Script::local_v4(), Script::local_v4(), 132);
    header.id = 7;
    header.more_fragments = true;
    socket.try_send_packet(Bytes::from(header.build(&[1u8; 8]))).unwrap();
    // The fragment waits for the rest of its packet until a timer runs out.
    assert!(script.stack.next_timer().is_some());
    assert_eq!(woken.times(), 1);
}

#[test]
fn tasks_that_wait_for_packets_are_woken_one_at_a_time() {
    let script = Script::new();
    let now = script.now();
    let input = |host: u8, seq: u16| script.port.input(now, [Received::borrowed(&ask(host, seq))]);
    let ((a, waker_a), (b, waker_b)) = (Woken::new(), Woken::new());
    let (mut cx_a, mut cx_b) = (std::task::Context::from_waker(&waker_a), std::task::Context::from_waker(&waker_b));
    let (mut first, mut second) = (script.port.outlet(), script.port.outlet());
    assert!(first.poll_ready(&mut cx_a).is_pending());
    assert!(second.poll_ready(&mut cx_b).is_pending());
    // A packet wakes the task that began to wait last, and no other.
    input(2, 1);
    assert_eq!((a.times(), b.times()), (0, 1));
    // That task looks at the port from then on: what comes meanwhile is its own to find,
    // in whatever lane it waits.
    for host in 3..20 {
        input(host, 1);
    }
    assert_eq!((a.times(), b.times()), (0, 1));
    let batch = second.take(now).expect("the packets it was woken for");
    assert_eq!(batch.len(), 18);
    input(2, 2);
    drop(batch);
    assert_eq!((a.times(), b.times()), (0, 1));
    // It turns to something else with a packet left: the other task is woken for it.
    second.rest();
    assert_eq!((a.times(), b.times()), (1, 1));
    assert_eq!(first.take(now).expect("the packet that was left").len(), 1);
    assert!(first.poll_ready(&mut cx_a).is_pending());
    assert!(second.poll_ready(&mut cx_b).is_pending());
    // A task that was woken and is gone before it took the packet leaves it to the next.
    input(2, 3);
    assert_eq!((a.times(), b.times()), (1, 2));
    drop(second);
    assert_eq!((a.times(), b.times()), (2, 2));
    assert_eq!(first.take(now).expect("the packet the other was woken for").len(), 1);
    assert!(first.poll_ready(&mut cx_a).is_pending());
    assert_eq!(script.port.waiting(), 0);
}

#[test]
fn a_task_leaves_packets_to_another_when_it_has_more_than_it_writes() {
    let script = Script::new();
    let now = script.now();
    let ((a, waker_a), (b, waker_b)) = (Woken::new(), Woken::new());
    let (mut cx_a, mut cx_b) = (std::task::Context::from_waker(&waker_a), std::task::Context::from_waker(&waker_b));
    let (mut first, mut second, mut driver) = (script.port.outlet(), script.port.outlet(), script.port.outlet());
    assert!(first.poll_ready(&mut cx_a).is_pending());
    assert!(second.poll_ready(&mut cx_b).is_pending());
    // A task that looks at the port finds what it brings in itself: nobody is woken.
    driver.look();
    assert!(!driver.hand_over(), "nothing waits");
    let requests: Vec<Vec<u8>> = (0..128u16).map(|seq| ask(3 + (seq % 64) as u8, seq)).collect();
    script.port.input(now, requests.iter().map(|request| Received::borrowed(request)));
    assert_eq!((a.times(), b.times()), (0, 0));
    // It leaves the packets to a task that waits, once: that task looks at the port from
    // then on, and the first does not have to wake anyone when it rests.
    assert!(driver.hand_over());
    assert_eq!((a.times(), b.times()), (0, 1));
    assert!(driver.hand_over());
    driver.rest();
    assert_eq!((a.times(), b.times()), (0, 1));
    // The batch of the task that was woken does not hold everything that waits: one more
    // task is woken for the rest, and takes it at the same time.
    let batch = second.take(now).expect("the packets it was woken for");
    assert_eq!((batch.len(), a.times()), (64, 1));
    let rest = first.take(now).expect("what the batch had no room for");
    let mut seqs: Vec<u16> = answers(&batch).into_iter().chain(answers(&rest)).map(|(_, seq)| seq).collect();
    // What waits behind the first batch in a lane it holds is free once the batch is gone.
    assert_eq!(script.port.waiting(), 128 - seqs.len());
    drop(batch);
    while let Some(behind) = first.take(now) {
        seqs.extend(answers(&behind).into_iter().map(|(_, seq)| seq));
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (0..128).collect::<Vec<u16>>());
    // A driver with nobody to leave the packets to writes them itself.
    drop(rest);
    assert!(first.poll_ready(&mut cx_a).is_pending());
    drop((first, second));
    driver.look();
    script.port.input(now, [Received::borrowed(&ask(2, 1))]);
    assert!(!driver.hand_over());
    assert_eq!(driver.take(now).expect("its own packet").len(), 1);
}

#[test]
fn a_device_that_completes_checksums_gets_them_as_they_are() {
    // Nothing the IP layer sends on its own leaves a checksum to the device; the reply to an
    // echo request is complete either way.
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    let mut script = Script::with(Interface::ip().offload(offload));
    script.inject(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data"));
    let (_, sent) = script.next_sent().unwrap();
    assert!(!sent.partial && sent.gso.is_none());
    assert!(matches!(sent.parse().transport, Transport::Icmpv4(icmpv4::Message::EchoReply { .. }, _)));
}

#[test]
fn a_datagram_for_nobody_is_counted() {
    let mut script = Script::new();
    script.inject(&udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:53".parse().unwrap(), b"query"));
    assert_eq!(drops(&script, DropReason::NoSocket), 1);
    let Transport::Icmpv4(message, quote) = script.expect().transport else { panic!() };
    assert_eq!(message, icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PORT, mtu: 0 });
    assert_eq!(ipv4::Header::parse(&quote, true).unwrap().protocol, protocol::UDP);
    // A protocol that nothing takes.
    script.sleep(Duration::from_secs(1));
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), 132).build(b"an association"));
    assert_eq!(drops(&script, DropReason::Protocol), 1);
    let Transport::Icmpv4(message, _) = script.expect().transport else { panic!() };
    assert_eq!(message, icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::PROTOCOL, mtu: 0 });
}

#[test]
fn a_port_wakes_whoever_waits_for_its_packets() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);

    let mut script = Script::new();
    assert_eq!(script.port.poll_output(&mut cx), Poll::Pending);
    assert_eq!(script.port.poll_output(&mut cx), Poll::Pending);
    script.port.input(script.now(), [Received::borrowed(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b""))]);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert_eq!(script.port.poll_output(&mut cx), Poll::Ready(()));
    script.collect();
    assert_eq!(script.port.poll_output(&mut cx), Poll::Pending);
    // A packet that brings no answer wakes nobody.
    script.port.input(script.now(), [Received::borrowed(&[0u8; 4])]);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
}
