//! An Ethernet interface: frames and the neighbors on the link.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::ethernet::{Address, Header, ethertype};
use tcpip::wire::{arp, ndp, protocol};
use tcpip::{Datagram, DropReason, Error, Interface, Local, UdpOptions};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Transport, udp};

/// The hardware address of the stack, and that of a host on its link.
const OWN: Address = Address([2, 0, 0, 0, 0, 1]);
const PEER: Address = Address([2, 0, 0, 0, 0, 2]);

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

/// A stack on an Ethernet interface.
fn script() -> Script {
    Script::with(Interface::ethernet(OWN))
}

/// The frames the stack has sent since the script last looked: the header of each, and what
/// it carries.
fn frames(script: &mut Script) -> Vec<(Header, Vec<u8>)> {
    script.collect();
    let mut frames = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        let (header, payload) = sent.ethernet();
        frames.push((header, payload.to_vec()));
    }
    frames
}

/// The ARP packet of a frame.
fn arp_of((header, payload): &(Header, Vec<u8>)) -> arp::Packet {
    assert_eq!(header.ethertype, ethertype::ARP);
    arp::Packet::parse(payload).unwrap()
}

/// The message of neighbor discovery in a frame, with the addresses of its packet.
fn ndp_of((header, payload): &(Header, Vec<u8>)) -> (IpAddr, IpAddr, ndp::Message) {
    assert_eq!(header.ethertype, ethertype::IPV6);
    let packet = packet::parse(payload);
    assert_eq!((packet.protocol, packet.hop_limit), (protocol::ICMPV6, 255));
    (packet.src, packet.dst, ndp::Message::parse(&packet.payload).unwrap().expect("a message of neighbor discovery"))
}

fn arp_packet(operation: arp::Operation, sender: (Address, &str), target: (Address, &str)) -> arp::Packet {
    arp::Packet { operation, sender_hardware: sender.0, sender_protocol: sender.1.parse().unwrap(), target_hardware: target.0, target_protocol: target.1.parse().unwrap() }
}

/// Has the host at `PEER` answer that it has the IPv4 address `ip`.
fn answer_arp(script: &mut Script, ip: &str) {
    let reply = arp_packet(arp::Operation::Reply, (PEER, ip), (OWN, Script::LOCAL_V4));
    script.inject(&packet::arp(OWN, &reply));
}

#[test]
fn frames_that_are_not_for_the_interface_are_dropped() {
    let mut script = script();
    let datagram = udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"data");
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    // For another hardware address.
    script.inject(&packet::in_frame(Address([2, 0, 0, 0, 0, 9]), PEER, &datagram));
    assert_eq!(drops(&script, DropReason::LinkAddress), 1);
    // Shorter than a header, and something that is neither IP nor ARP.
    script.inject(&[0u8; 10]);
    script.inject(&packet::frame(OWN, PEER, 0x88cc, b"something else"));
    assert_eq!((drops(&script, DropReason::LinkHeader), drops(&script, DropReason::LinkProtocol)), (1, 1));
    assert_eq!(socket.try_recv(), Err(Error::WouldBlock));
    // For the interface, and for everyone.
    script.inject(&packet::in_frame(OWN, PEER, &datagram));
    let received = socket.try_recv().unwrap();
    assert_eq!((received.src, received.link, &received.payload[..]), (addr("10.0.0.2:4000"), Some(PEER), &b"data"[..]));
    script.inject(&packet::in_frame(Address::BROADCAST, PEER, &udp(addr("10.0.0.2:4000"), addr("10.0.0.255:53"), b"to all")));
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"to all");
    // A frame padded to the smallest size a wire carries.
    let mut padded = packet::in_frame(OWN, PEER, &udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"x"));
    padded.resize(60, 0);
    script.inject(&padded);
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"x");
    script.expect_nothing();
}

#[test]
fn whoever_asks_for_an_address_of_the_interface_is_answered_and_remembered() {
    let mut script = script();
    let request = arp_packet(arp::Operation::Request, (PEER, "10.0.0.2"), (Address::default(), "10.0.0.1"));
    script.inject(&packet::arp(Address::BROADCAST, &request));
    let sent = frames(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0.dst, sent[0].0.src), (PEER, OWN));
    assert_eq!(arp_of(&sent[0]), arp_packet(arp::Operation::Reply, (OWN, "10.0.0.1"), (PEER, "10.0.0.2")));
    // Nobody has to be asked for the address of the host that asked.
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    socket.try_send(&[Datagram::to(addr("10.0.0.2:4000"), Bytes::from_static(b"hello"))]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0), (1, Header { dst: PEER, src: OWN, ethertype: ethertype::IPV4 }));
    assert_eq!(packet::parse(&sent[0].1).transport, Transport::Udp(53, 4000, b"hello".to_vec()));
    // A question for another host is none of the interface's business, and its sender is
    // not remembered.
    let other = arp_packet(arp::Operation::Request, (Address([2, 0, 0, 0, 0, 3]), "10.0.0.3"), (Address::default(), "10.0.0.2"));
    script.inject(&packet::arp(Address::BROADCAST, &other));
    assert!(frames(&mut script).is_empty());
    socket.try_send(&[Datagram::to(addr("10.0.0.3:4000"), Bytes::new())]).unwrap();
    assert_eq!(arp_of(&frames(&mut script)[0]).operation, arp::Operation::Request);
    // What is no ARP for IPv4 over Ethernet, or comes from the interface's own address.
    script.inject(&packet::frame(Address::BROADCAST, PEER, ethertype::ARP, &[0u8; 28]));
    let own = arp_packet(arp::Operation::Request, (OWN, "10.0.0.9"), (Address::default(), "10.0.0.1"));
    script.inject(&packet::frame(Address::BROADCAST, PEER, ethertype::ARP, &{
        let mut bytes = [0u8; arp::LEN];
        own.emit(&mut bytes);
        bytes
    }));
    assert_eq!((drops(&script, DropReason::LinkHeader), drops(&script, DropReason::LinkAddress)), (1, 1));
}

#[test]
fn a_packet_waits_until_its_neighbor_has_answered() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let peer = addr("10.0.0.2:4000");
    socket.try_send(&[Datagram::to(peer, Bytes::from_static(b"first"))]).unwrap();
    // Everyone on the link is asked who has the address.
    let sent = frames(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, Header { dst: Address::BROADCAST, src: OWN, ethertype: ethertype::ARP });
    assert_eq!(arp_of(&sent[0]), arp_packet(arp::Operation::Request, (OWN, "10.0.0.1"), (Address::default(), "10.0.0.2")));
    // More packets for the neighbor wait with the first; nobody is asked again for them.
    socket.try_send(&[Datagram::to(peer, Bytes::from_static(b"second"))]).unwrap();
    assert!(frames(&mut script).is_empty());
    assert_eq!(script.stack.memory_used(), 2 * 42 + 5 + 6, "what waits is counted");
    answer_arp(&mut script, "10.0.0.2");
    let sent = frames(&mut script);
    assert_eq!(sent.iter().map(|(header, _)| header.dst).collect::<Vec<_>>(), [PEER, PEER]);
    assert_eq!(packet::parse(&sent[0].1).transport, Transport::Udp(53, 4000, b"first".to_vec()));
    assert_eq!(packet::parse(&sent[1].1).transport, Transport::Udp(53, 4000, b"second".to_vec()));
    assert_eq!(script.stack.memory_used(), 0);
    // From now on packets go at once.
    socket.try_send(&[Datagram::to(peer, Bytes::from_static(b"third"))]).unwrap();
    assert_eq!(frames(&mut script).len(), 1);
    // A destination behind a router goes to the hardware address of the router.
    script.stack.add_route("192.0.2.0/24".parse().unwrap(), tcpip::Route::through(&script.interface).via("10.0.0.2".parse().unwrap())).unwrap();
    socket.try_send(&[Datagram::to(addr("192.0.2.7:9"), Bytes::new())]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0.dst, packet::parse(&sent[0].1).dst), (1, PEER, "192.0.2.7".parse().unwrap()));
    assert_eq!(script.stack.stats().dropped_total(), 0);
}

#[test]
fn a_neighbor_that_does_not_answer_is_asked_three_times_and_given_up() {
    let mut script = script();
    let start = script.now();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let peer = addr("10.0.0.2:4000");
    socket.connect(peer);
    for index in 0..20u8 {
        socket.try_send(&[Datagram::to(peer, Bytes::from(vec![index]))]).unwrap();
    }
    // No more than sixteen wait: the ones that have waited longest make room.
    assert_eq!(drops(&script, DropReason::Neighbor), 4);
    script.collect();
    let mut asked = Vec::new();
    script.run_until(start + Duration::from_millis(2999));
    while let Some((at, sent)) = script.next_sent() {
        assert_eq!(arp::Packet::parse(sent.ethernet().1).unwrap().operation, arp::Operation::Request);
        asked.push(at.since(start).as_millis());
    }
    assert_eq!(asked, [0, 1000, 2000]);
    assert_eq!(socket.take_error(), None);
    // After the third second: what waited is dropped, and its sender is told.
    script.sleep(Duration::from_millis(1));
    assert!(frames(&mut script).is_empty());
    assert_eq!((drops(&script, DropReason::Neighbor), script.stack.memory_used()), (20, 0));
    assert_eq!(socket.take_error(), Some(Error::HostUnreachable));
    assert_eq!(script.stack.next_timer(), None);
    // The next packet starts over; an answer that comes now lets it through with the four
    // that were dropped for want of room gone for good.
    socket.try_send(&[Datagram::to(peer, Bytes::from_static(b"again"))]).unwrap();
    assert_eq!(frames(&mut script).len(), 1);
    answer_arp(&mut script, "10.0.0.2");
    let sent = frames(&mut script);
    assert_eq!(packet::parse(&sent[0].1).transport, Transport::Udp(53, 4000, b"again".to_vec()));
}

#[test]
fn neighbors_over_ipv6_are_found_by_neighbor_discovery() {
    let mut script = script();
    let local: Ipv6Addr = Script::LOCAL_V6.parse().unwrap();
    let peer: Ipv6Addr = Script::PEER_V6.parse().unwrap();
    let link_local = script.interface.addresses().iter().map(|prefix| prefix.addr()).find(|addr| matches!(addr, IpAddr::V6(v6) if v6.segments()[0] == 0xfe80)).expect("an address on the link");
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    socket.try_send(&[Datagram::to(addr("[fd00::2]:4000"), Bytes::from_static(b"hello"))]).unwrap();
    // The group of the address is asked, from the interface's address on the link.
    let sent = frames(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.dst, Address([0x33, 0x33, 0xff, 0, 0, 2]));
    let (src, dst, message) = ndp_of(&sent[0]);
    assert_eq!((src, dst), (link_local, IpAddr::V6(ndp::solicited_node(peer))));
    assert_eq!(message, ndp::Message::NeighborSolicit { target: peer, options: ndp::Options { source_link: Some(OWN), ..ndp::Options::default() } });
    // The neighbor answers: what waited goes out.
    let IpAddr::V6(asker) = link_local else { panic!() };
    let advert = ndp::Message::NeighborAdvert { router: false, solicited: true, overriding: true, target: peer, options: ndp::Options { target_link: Some(PEER), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(OWN, PEER, &packet::ndp(peer, asker, &advert)));
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0), (1, Header { dst: PEER, src: OWN, ethertype: ethertype::IPV6 }));
    assert_eq!(packet::parse(&sent[0].1).transport, Transport::Udp(53, 4000, b"hello".to_vec()));
    // A neighbor that asks for an address of the interface is answered, and remembered by
    // the hardware address it gives.
    let other: Ipv6Addr = "fd00::3".parse().unwrap();
    let other_mac = Address([2, 0, 0, 0, 0, 3]);
    let solicit = ndp::Message::NeighborSolicit { target: local, options: ndp::Options { source_link: Some(other_mac), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(Address([0x33, 0x33, 0xff, 0, 0, 1]), other_mac, &packet::ndp(other, ndp::solicited_node(local), &solicit)));
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0.dst), (1, other_mac));
    let (src, dst, message) = ndp_of(&sent[0]);
    assert_eq!((src, dst), (IpAddr::V6(local), IpAddr::V6(other)));
    assert_eq!(message, ndp::Message::NeighborAdvert { router: false, solicited: true, overriding: true, target: local, options: ndp::Options { target_link: Some(OWN), ..ndp::Options::default() } });
    socket.try_send(&[Datagram::to(addr("[fd00::3]:4000"), Bytes::new())]).unwrap();
    assert_eq!(frames(&mut script)[0].0.dst, other_mac);
    // A message that a router has passed on, with fewer hops left, is not believed.
    let mut passed_on = packet::ndp(other, local, &solicit);
    passed_on[7] = 254;
    script.inject(&packet::in_frame(OWN, other_mac, &passed_on));
    assert!(frames(&mut script).is_empty());
    assert_eq!(drops(&script, DropReason::IcmpIgnored), 1);
    // A question for an address that is not the interface's.
    let elsewhere = ndp::Message::NeighborSolicit { target: "fd00::9".parse().unwrap(), options: ndp::Options { source_link: Some(other_mac), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(OWN, other_mac, &packet::ndp(other, local, &elsewhere)));
    assert!(frames(&mut script).is_empty());
}

#[test]
fn a_neighbor_that_has_been_quiet_is_asked_before_it_is_given_up() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let peer = addr("10.0.0.2:4000");
    socket.try_send(&[Datagram::to(peer, Bytes::new())]).unwrap();
    answer_arp(&mut script, "10.0.0.2");
    frames(&mut script);
    // For thirty seconds after its answer the neighbor counts as reachable.
    script.sleep(Duration::from_secs(29));
    socket.try_send(&[Datagram::to(peer, Bytes::new())]).unwrap();
    assert_eq!((frames(&mut script).len(), script.stack.next_timer()), (1, None));
    // Later, a packet still goes to the address that is known; five seconds after it the
    // neighbor itself is asked, three times.
    script.sleep(Duration::from_secs(2));
    let stale = script.now();
    socket.try_send(&[Datagram::to(peer, Bytes::new())]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0.dst, sent[0].0.ethertype), (1, PEER, ethertype::IPV4));
    script.run_until(stale + Duration::from_millis(7999));
    let mut asked = Vec::new();
    while let Some((at, sent)) = script.next_sent() {
        let (header, payload) = sent.ethernet();
        assert_eq!((header.dst, arp::Packet::parse(payload).unwrap().operation), (PEER, arp::Operation::Request), "the neighbor alone is asked");
        asked.push(at.since(stale).as_millis());
    }
    assert_eq!(asked, [5000, 6000, 7000]);
    // It says nothing: its address is forgotten, and the next packet has everyone asked.
    script.sleep(Duration::from_millis(1));
    socket.try_send(&[Datagram::to(peer, Bytes::new())]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0.dst), (1, Address::BROADCAST));
    // It answers the question: reachable again, and no more questions for half a minute.
    answer_arp(&mut script, "10.0.0.2");
    assert_eq!(frames(&mut script).len(), 1);
    script.sleep(Duration::from_secs(31));
    socket.try_send(&[Datagram::to(peer, Bytes::new())]).unwrap();
    frames(&mut script);
    script.sleep(Duration::from_secs(5));
    assert_eq!(arp_of(&frames(&mut script)[0]).target_protocol, Ipv4Addr::new(10, 0, 0, 2));
    answer_arp(&mut script, "10.0.0.2");
    script.sleep(Duration::from_secs(10));
    assert!(frames(&mut script).is_empty());
    assert_eq!(script.stack.next_timer(), None);
}

#[test]
fn what_goes_to_everyone_or_to_a_group_needs_no_question() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(5353), UdpOptions::default()).unwrap();
    for (dst, hardware) in [
        ("10.0.0.255:9", Address::BROADCAST),
        ("255.255.255.255:9", Address::BROADCAST),
        ("224.0.0.251:5353", Address([0x01, 0x00, 0x5e, 0, 0, 0xfb])),
        ("239.129.1.2:9", Address([0x01, 0x00, 0x5e, 1, 1, 2])),
        ("[ff02::fb]:5353", Address([0x33, 0x33, 0, 0, 0, 0xfb])),
    ] {
        let datagram = Datagram { interface: Some(script.interface.id()), ..Datagram::to(addr(dst), Bytes::from_static(b"to many")) };
        socket.try_send(&[datagram]).unwrap();
        let sent = frames(&mut script);
        assert_eq!((sent.len(), sent[0].0.dst), (1, hardware), "{dst}");
    }
}

#[test]
fn a_datagram_that_names_a_hardware_address_goes_there_unasked() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(67), UdpOptions::default()).unwrap();
    // A host without an address asks everyone for one.
    let discover = udp(addr("0.0.0.0:68"), addr("255.255.255.255:67"), b"discover");
    script.inject(&packet::in_frame(Address::BROADCAST, PEER, &discover));
    let request = socket.try_recv().unwrap();
    assert_eq!((request.src, request.dst, request.link), (addr("0.0.0.0:68"), addr("255.255.255.255:67"), Some(PEER)));
    // The answer goes to the address the host is being given, at the hardware address it
    // asked from: nobody can be asked who has an address that nobody has yet.
    let offer = Datagram { dst: addr("10.0.0.50:68"), ..request.reply(Bytes::from_static(b"offer")) };
    socket.try_send(&[Datagram { src: addr("10.0.0.1:67"), ..offer }]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0), (1, Header { dst: PEER, src: OWN, ethertype: ethertype::IPV4 }));
    let packet = packet::parse(&sent[0].1);
    assert_eq!((packet.src, packet.dst, packet.transport), ("10.0.0.1".parse().unwrap(), "10.0.0.50".parse().unwrap(), Transport::Udp(67, 68, b"offer".to_vec())));
    // Or to everyone, from the address of the interface.
    let to_all = Datagram { interface: request.interface, ..Datagram::to(addr("255.255.255.255:68"), Bytes::from_static(b"offer")) };
    socket.try_send(&[to_all]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent[0].0.dst, packet::parse(&sent[0].1).src), (Address::BROADCAST, "10.0.0.1".parse().unwrap()));
}

#[test]
fn an_interface_that_stands_in_for_prefixes_answers_for_their_addresses() {
    let proxy = ["192.0.2.0/24".parse().unwrap(), "2001:db8::/64".parse().unwrap()];
    let mut script = Script::with(Interface::ethernet(OWN).any_address(true).proxy(proxy));
    script.sleep(Duration::from_secs(3));
    while script.next_sent().is_some() {}
    // A host asks for another address of the prefix: it is given the interface's.
    let ask = |target: &str, sender: &str| packet::arp(Address::BROADCAST, &arp_packet(arp::Operation::Request, (PEER, sender), (Address::default(), target)));
    script.inject(&ask("192.0.2.7", "192.0.2.2"));
    let sent = frames(&mut script);
    assert_eq!(arp_of(&sent[0]), arp_packet(arp::Operation::Reply, (OWN, "192.0.2.7"), (PEER, "192.0.2.2")));
    // A host that looks whether its own address is free, or says that it has it, hears
    // nothing: the address is the host's to take.
    script.inject(&ask("192.0.2.2", "0.0.0.0"));
    script.inject(&ask("192.0.2.2", "192.0.2.2"));
    // Nor is anyone answered about addresses outside the prefixes.
    script.inject(&ask("198.51.100.1", "192.0.2.2"));
    assert!(frames(&mut script).is_empty());
    // The same over IPv6.
    let client: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let target: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let solicit = |target: Ipv6Addr, src: Ipv6Addr| {
        let options = ndp::Options { source_link: (!src.is_unspecified()).then_some(PEER), ..ndp::Options::default() };
        let group = ndp::solicited_node(target);
        packet::in_frame(Address::of_ipv6_group(group), PEER, &packet::ndp(src, group, &ndp::Message::NeighborSolicit { target, options }))
    };
    script.inject(&solicit(target, client));
    let sent = frames(&mut script);
    assert_eq!(sent.len(), 1);
    let (src, dst, message) = ndp_of(&sent[0]);
    assert_eq!((src, dst), (IpAddr::V6(target), IpAddr::V6(client)));
    assert!(matches!(message, ndp::Message::NeighborAdvert { solicited: true, target: answered, .. } if answered == target));
    script.inject(&solicit(client, Ipv6Addr::UNSPECIFIED));
    script.inject(&solicit("2001:db9::1".parse().unwrap(), client));
    assert!(frames(&mut script).is_empty());
    // What the host then sends to the address arrives at the stack.
    let socket = script.stack.udp_bind(Local::Any, UdpOptions::default()).unwrap();
    script.inject(&packet::in_frame(OWN, PEER, &udp(addr("192.0.2.2:4000"), addr("192.0.2.7:53"), b"for the other host")));
    let datagram = socket.try_recv().unwrap();
    assert_eq!(datagram.dst, addr("192.0.2.7:53"));
    socket.try_send(&[datagram.reply(Bytes::from_static(b"from it"))]).unwrap();
    let sent = frames(&mut script);
    assert_eq!((sent.len(), sent[0].0.dst, packet::parse(&sent[0].1).src), (1, PEER, "192.0.2.7".parse().unwrap()));
}
