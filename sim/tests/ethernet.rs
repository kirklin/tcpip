//! An Ethernet interface: frames, the neighbors on the link, and the addresses the interface
//! takes into use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::ethernet::{Address, Header, ethertype};
use tcpip::wire::{arp, ndp, protocol};
use tcpip::{AddressStatus, Datagram, DropReason, Error, Instant, Interface, Local, UdpOptions};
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

/// A stack on an Ethernet interface that uses its addresses from the start, after it has
/// said that it has them.
fn script() -> Script {
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false));
    script.sleep(Duration::from_secs(3));
    while script.next_sent().is_some() {}
    script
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
fn an_interface_that_is_removed_drops_what_waits_for_its_neighbors_and_forgets_its_timers() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    for data in [&b"first"[..], b"second"] {
        socket.try_send(&[Datagram::to(addr("10.0.0.2:4000"), Bytes::copy_from_slice(data))]).unwrap();
    }
    // The question for the neighbor waits in the port, the two datagrams for its answer.
    assert_eq!((script.port.waiting(), script.stack.memory_used()), (1, 42 + 2 * 42 + 5 + 6));
    assert!(script.stack.next_timer().is_some());
    script.interface.remove().unwrap();
    assert_eq!((drops(&script, DropReason::InterfaceRemoved), script.port.waiting(), script.stack.memory_used()), (3, 0, 0));
    // Nothing is left to do later for the interface, and nothing goes that way again.
    assert_eq!(script.stack.next_timer(), None);
    answer_arp(&mut script, "10.0.0.2");
    assert!(frames(&mut script).is_empty());
    assert_eq!(drops(&script, DropReason::InterfaceRemoved), 4);
    assert_eq!(script.stack.route("10.0.0.2".parse().unwrap()).err(), Some(Error::NetworkUnreachable));
}

#[test]
fn hosts_tried_one_after_another_take_no_more_room_than_the_neighbors_have() {
    let mut script = script();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let host = |index: u32| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0a02_0000 + index)), 4000);
    // Every host of a large prefix, none of which is there.
    let mut asked = 0;
    for index in 0..5000 {
        socket.try_send(&[Datagram::to(host(index), Bytes::from_static(b"anyone?"))]).unwrap();
        if index % 500 == 0 {
            asked += frames(&mut script).len();
        }
    }
    asked += frames(&mut script).len();
    assert_eq!(asked, 4096, "as many are asked for as the interface remembers");
    assert_eq!(drops(&script, DropReason::Neighbor), 5000 - 4096);
    // Those that never answer are given up and forgotten: there is room again.
    script.sleep(Duration::from_secs(3));
    frames(&mut script);
    socket.try_send(&[Datagram::to(host(6000), Bytes::from_static(b"anyone?"))]).unwrap();
    let asked = frames(&mut script);
    assert_eq!((asked.len(), arp_of(&asked[0]).target_protocol), (1, Ipv4Addr::from(0x0a02_0000 + 6000)));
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
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false).any_address(true).proxy(proxy));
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

#[test]
fn an_ipv4_address_is_probed_and_announced_before_it_is_used() {
    let mut script = Script::with_stack(tcpip::Stack::builder([7; 32]), Interface::ethernet(OWN));
    let own: IpAddr = Script::local_v4();
    assert_eq!(script.interface.address_status(own), Some(AddressStatus::Tentative));
    assert!(!script.interface.addresses().iter().any(|prefix| prefix.addr() == own));
    // While it looks, the interface does not answer for the address and takes nothing
    // that is sent to it.
    let ask = arp_packet(arp::Operation::Request, (PEER, "10.0.0.2"), (Address::default(), "10.0.0.1"));
    script.inject(&packet::arp(Address::BROADCAST, &ask));
    script.inject(&packet::in_frame(OWN, PEER, &udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"too early")));
    assert_eq!(drops(&script, DropReason::NotLocal), 1);
    // Three questions from no address, a second or two apart after a start of up to a
    // second; two seconds after the last one the address is the interface's, which says so
    // twice.
    script.run_until(Instant::from_secs(12));
    let mut probes = Vec::new();
    let mut claims = Vec::new();
    while let Some((at, sent)) = script.next_sent() {
        let (header, payload) = sent.ethernet();
        if header.ethertype != ethertype::ARP {
            continue;
        }
        let packet = arp::Packet::parse(payload).unwrap();
        assert_eq!((header.dst, packet.operation, packet.target_protocol), (Address::BROADCAST, arp::Operation::Request, Ipv4Addr::new(10, 0, 0, 1)));
        if packet.sender_protocol.is_unspecified() { probes.push(at.as_millis()) } else { claims.push(at.as_millis()) }
    }
    assert_eq!((probes.len(), claims.len()), (3, 2), "{probes:?} {claims:?}");
    assert!(probes[0] <= 1000 && (1000..=2000).contains(&(probes[1] - probes[0])) && (1000..=2000).contains(&(probes[2] - probes[1])), "{probes:?}");
    assert_eq!((claims[0] - probes[2], claims[1] - claims[0]), (2000, 2000));
    assert_eq!(script.interface.address_status(own), Some(AddressStatus::Assigned));
    assert!(script.interface.addresses().iter().any(|prefix| prefix.addr() == own));
    script.inject(&packet::arp(Address::BROADCAST, &ask));
    assert_eq!(arp_of(&frames(&mut script)[0]).operation, arp::Operation::Reply);
    // Another host claims the address later: the interface says once more that it has it,
    // no more than once in ten seconds, and keeps it.
    let thief = arp_packet(arp::Operation::Request, (PEER, "10.0.0.1"), (Address::default(), "10.0.0.1"));
    script.inject(&packet::arp(Address::BROADCAST, &thief));
    let sent = frames(&mut script);
    assert_eq!((sent.len(), arp_of(&sent[0]).sender_protocol, sent[0].0.dst), (1, Ipv4Addr::new(10, 0, 0, 1), Address::BROADCAST));
    script.inject(&packet::arp(Address::BROADCAST, &thief));
    assert!(frames(&mut script).is_empty());
    script.sleep(Duration::from_secs(10));
    script.inject(&packet::arp(Address::BROADCAST, &thief));
    assert_eq!(frames(&mut script).len(), 1);
    assert_eq!(script.interface.address_status(own), Some(AddressStatus::Assigned));
}

#[test]
fn an_address_that_another_host_has_is_not_used() {
    for by_probe in [false, true] {
        let mut script = Script::with_stack(tcpip::Stack::builder([8; 32]), Interface::ethernet(OWN));
        script.sleep(Duration::from_millis(1100));
        // Another host answers that it has the address, or is asking for it too.
        let other = if by_probe {
            arp_packet(arp::Operation::Request, (PEER, "0.0.0.0"), (Address::default(), "10.0.0.1"))
        } else {
            arp_packet(arp::Operation::Reply, (PEER, "10.0.0.1"), (OWN, "0.0.0.0"))
        };
        script.inject(&packet::arp(Address::BROADCAST, &other));
        assert_eq!(script.interface.address_status(Script::local_v4()), Some(AddressStatus::Duplicate));
        script.sleep(Duration::from_secs(15));
        let claimed = frames(&mut script).iter().filter(|(header, _)| header.ethertype == ethertype::ARP).any(|frame| arp_of(frame).sender_protocol == Ipv4Addr::new(10, 0, 0, 1));
        assert!(!claimed, "the interface never says that it has the address");
        assert_eq!(script.interface.address_status(Script::local_v4()), Some(AddressStatus::Duplicate));
        assert!(!script.interface.addresses().iter().any(|prefix| prefix.addr() == Script::local_v4()));
        // It can be taken away and given again, to be looked for anew.
        script.interface.remove_address(Script::local_v4()).unwrap();
        assert_eq!(script.interface.address_status(Script::local_v4()), None);
        script.interface.add_address("10.0.0.1/24".parse().unwrap()).unwrap();
        script.sleep(Duration::from_secs(12));
        assert_eq!(script.interface.address_status(Script::local_v4()), Some(AddressStatus::Assigned));
    }
}

#[test]
fn an_ipv6_address_is_asked_for_before_it_is_used() {
    let mut script = Script::with_stack(tcpip::Stack::builder([9; 32]), Interface::ethernet(OWN));
    let own: Ipv6Addr = Script::LOCAL_V6.parse().unwrap();
    assert_eq!(script.interface.address_status(own.into()), Some(AddressStatus::Tentative));
    script.run_until(Instant::from_secs(3));
    // One question for each of the two addresses, the given one and the one on the link:
    // from no address, to the group of the address.
    let mut asked = Vec::new();
    let mut reports = 0;
    while let Some((at, sent)) = script.next_sent() {
        let (header, payload) = sent.ethernet();
        if header.ethertype != ethertype::IPV6 {
            continue;
        }
        // The routers are told that the interface listens to the groups of its addresses.
        if matches!(packet::parse(payload).transport, Transport::Icmpv6(tcpip::wire::icmpv6::Message::Other { kind: 143, .. }, _)) {
            reports += 1;
            continue;
        }
        let (src, dst, message) = ndp_of(&(header, payload.to_vec()));
        let ndp::Message::NeighborSolicit { target, options } = message else { panic!("{message:?}") };
        assert_eq!((src, dst, options.source_link), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), IpAddr::V6(ndp::solicited_node(target)), None));
        assert_eq!(header.dst, Address::of_ipv6_group(ndp::solicited_node(target)));
        assert!(at.as_millis() <= 1000);
        asked.push(target);
    }
    assert_eq!((asked.len(), reports), (2, 4), "two questions, and each of the two groups reported twice");
    assert!(asked.contains(&own) && asked.iter().any(|target| target.segments()[0] == 0xfe80));
    // A second after its question each address is the interface's.
    assert_eq!(script.interface.address_status(own.into()), Some(AddressStatus::Assigned));
    assert_eq!(script.interface.addresses().iter().filter(|prefix| !prefix.is_ipv4()).count(), 2);
    // A host that asks whether the address is free is told that it is not, with everyone
    // listening.
    let probe = ndp::Message::NeighborSolicit { target: own, options: ndp::Options::default() };
    let group = ndp::solicited_node(own);
    script.inject(&packet::in_frame(Address::of_ipv6_group(group), PEER, &packet::ndp(Ipv6Addr::UNSPECIFIED, group, &probe)));
    let sent = frames(&mut script);
    let (src, dst, message) = ndp_of(&sent[0]);
    assert_eq!((src, dst, sent[0].0.dst), (IpAddr::V6(own), "ff02::1".parse().unwrap(), Address([0x33, 0x33, 0, 0, 0, 1])));
    assert!(matches!(message, ndp::Message::NeighborAdvert { solicited: false, overriding: true, .. }));
}

#[test]
fn a_question_of_its_own_that_the_link_brings_back_is_no_other_host() {
    let mut script = Script::with_stack(tcpip::Stack::builder([10; 32]), Interface::ethernet(OWN));
    let own: Ipv6Addr = Script::LOCAL_V6.parse().unwrap();
    script.sleep(Duration::from_millis(100));
    // A bridge sends the interface's own question back to it, from its own hardware address.
    let group = ndp::solicited_node(own);
    let probe = ndp::Message::NeighborSolicit { target: own, options: ndp::Options::default() };
    script.inject(&packet::in_frame(Address::of_ipv6_group(group), OWN, &packet::ndp(Ipv6Addr::UNSPECIFIED, group, &probe)));
    assert_eq!(drops(&script, DropReason::LinkAddress), 1);
    script.sleep(Duration::from_secs(5));
    assert_eq!(script.interface.address_status(own.into()), Some(AddressStatus::Assigned));
}

#[test]
fn a_neighbor_is_never_taken_to_have_a_hardware_address_of_many() {
    let mut script = script();
    let peer: Ipv6Addr = Script::PEER_V6.parse().unwrap();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    socket.try_send(&[Datagram::to(addr("[fd00::2]:4000"), Bytes::from_static(b"hello"))]).unwrap();
    let (asker, _, _) = ndp_of(&frames(&mut script)[0]);
    let IpAddr::V6(asker) = asker else { panic!() };
    // Answers that name a group, or name no address for a neighbor whose address is not
    // known, say nothing.
    for target_link in [Some(Address::BROADCAST), Some(Address([0x33, 0x33, 0, 0, 0, 1])), None] {
        let advert = ndp::Message::NeighborAdvert { router: false, solicited: true, overriding: true, target: peer, options: ndp::Options { target_link, ..ndp::Options::default() } };
        script.inject(&packet::in_frame(OWN, PEER, &packet::ndp(peer, asker, &advert)));
        assert!(frames(&mut script).is_empty(), "{target_link:?}");
    }
    // The answer that names the neighbor's own lets the datagram out.
    let advert = ndp::Message::NeighborAdvert { router: false, solicited: true, overriding: true, target: peer, options: ndp::Options { target_link: Some(PEER), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(OWN, PEER, &packet::ndp(peer, asker, &advert)));
    assert_eq!(frames(&mut script)[0].0.dst, PEER);
}

#[test]
fn an_advertisement_of_a_router_that_is_not_on_the_link_teaches_nothing() {
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false).accept_router_advertisements(true));
    script.sleep(Duration::from_secs(3));
    frames(&mut script);
    // From an address that is not one on the link.
    let router: Ipv6Addr = "fd00::fe".parse().unwrap();
    let router_mac = Address([2, 0, 0, 0, 0, 0xfe]);
    let message = ndp::Message::RouterAdvert { hop_limit: 64, managed: false, other: false, lifetime: 1800, reachable_time: 0, retransmit_time: 0, options: ndp::Options { source_link: Some(router_mac), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), router_mac, &packet::ndp(router, "ff02::1".parse().unwrap(), &message)));
    assert_eq!(drops(&script, DropReason::IpSource), 1);
    // Its hardware address is not known for it: a datagram to it asks for it first.
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    socket.try_send(&[Datagram::to(addr("[fd00::fe]:4000"), Bytes::from_static(b"hello"))]).unwrap();
    let sent = frames(&mut script);
    assert!(matches!(ndp_of(&sent[0]).2, ndp::Message::NeighborSolicit { .. }));
}

#[test]
fn a_question_from_an_address_no_host_can_have_is_not_answered() {
    let mut script = script();
    for sender in ["10.0.0.255", "255.255.255.255", "224.0.0.1", "127.0.0.1"] {
        let request = arp_packet(arp::Operation::Request, (PEER, sender), (Address::default(), "10.0.0.1"));
        script.inject(&packet::arp(Address::BROADCAST, &request));
    }
    assert!(frames(&mut script).is_empty());
    assert_eq!(drops(&script, DropReason::IpSource), 4);
}

#[test]
fn an_ipv6_address_that_another_host_has_is_not_used() {
    for by_question in [false, true] {
        let mut script = Script::with_stack(tcpip::Stack::builder([10; 32]), Interface::ethernet(OWN));
        let own: Ipv6Addr = Script::LOCAL_V6.parse().unwrap();
        script.sleep(Duration::from_millis(1100));
        let group = ndp::solicited_node(own);
        let frame = if by_question {
            // Another host asks for the same address.
            let probe = ndp::Message::NeighborSolicit { target: own, options: ndp::Options::default() };
            packet::in_frame(Address::of_ipv6_group(group), PEER, &packet::ndp(Ipv6Addr::UNSPECIFIED, group, &probe))
        } else {
            // Or says that it has it.
            let advert = ndp::Message::NeighborAdvert { router: false, solicited: false, overriding: true, target: own, options: ndp::Options { target_link: Some(PEER), ..ndp::Options::default() } };
            packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), PEER, &packet::ndp(own, "ff02::1".parse().unwrap(), &advert))
        };
        script.inject(&frame);
        assert_eq!(script.interface.address_status(own.into()), Some(AddressStatus::Duplicate), "by a question: {by_question}");
        script.sleep(Duration::from_secs(5));
        assert_eq!(script.interface.address_status(own.into()), Some(AddressStatus::Duplicate));
        assert!(!script.interface.addresses().iter().any(|prefix| prefix.addr() == IpAddr::V6(own)));
    }
}
