//! Packets for other hosts are passed on.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::ethernet::Address;
use tcpip::wire::tcp::Flags;
use tcpip::wire::{arp, icmpv4, icmpv6, ipv4, protocol};
use tcpip::{DropReason, Instant, Interface, InterfaceBuilder, Offload, Port, Received, Route, Stack};
use tcpip_sim::packet::{self, Ip, Parsed, Sent, Tcp, Transport, udp};
use xtun_wire::{Checksum, Gso, GsoKind};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A stack between two links: `10.0.0.0/24` and `fd00::/64` on one side, `10.0.1.0/24` and
/// `fd01::/64` on the other, and behind a router on the far side everything else.
struct Router {
    stack: Stack,
    near: Port,
    far: Port,
    far_interface: Interface,
    now: Instant,
}

impl Router {
    fn new(near: InterfaceBuilder, far: InterfaceBuilder) -> Router {
        let stack = Stack::builder().seed([4; 32]).build(Instant::ZERO);
        let near = stack.add_interface(near.forwarding(true)).unwrap();
        near.add_address("10.0.0.1/24".parse().unwrap()).unwrap();
        near.add_address("fd00::1/64".parse().unwrap()).unwrap();
        let far = stack.add_interface(far.forwarding(true)).unwrap();
        far.add_address("10.0.1.1/24".parse().unwrap()).unwrap();
        far.add_address("fd01::1/64".parse().unwrap()).unwrap();
        stack.add_route("203.0.113.0/24".parse().unwrap(), Route::through(&far).via("10.0.1.254".parse().unwrap())).unwrap();
        Router { near: near.port(0), far: far.port(0), far_interface: far, stack, now: Instant::ZERO }
    }

    fn plain() -> Router {
        Router::new(Interface::ip(), Interface::ip())
    }

    /// Hands the stack a packet on its near side.
    fn arrive(&self, packet: &[u8]) {
        self.near.input(self.now, [Received::borrowed(packet)]);
    }

    fn sent(&self, port: &Port) -> Vec<Sent> {
        let mut sent = Vec::new();
        port.output(self.now, &mut |packets| sent.extend(packets.iter().map(Sent::of)));
        sent
    }

    /// What has left on the far side, read.
    fn passed_on(&self) -> Vec<Parsed> {
        self.sent(&self.far).iter().map(Sent::parse).collect()
    }

    /// What has gone back out on the near side, read.
    fn answered(&self) -> Vec<Parsed> {
        self.sent(&self.near).iter().map(Sent::parse).collect()
    }

    fn sleep(&mut self, duration: Duration) {
        let end = self.now + duration;
        while let Some(timer) = self.stack.next_timer().filter(|timer| *timer <= end) {
            self.now = self.now.max(timer);
            self.stack.advance(self.now);
        }
        self.now = end;
        self.stack.advance(end);
    }

    fn drops(&self, reason: DropReason) -> u64 {
        self.stack.stats().dropped(reason)
    }
}

#[test]
fn a_packet_for_another_host_is_passed_on_with_one_hop_less() {
    for (src, dst) in [("10.0.0.2:4000", "10.0.1.2:53"), ("[fd00::2]:4000", "[fd01::2]:53"), ("10.0.0.2:4000", "203.0.113.9:53")] {
        let router = Router::plain();
        let mut ip = Ip::new(addr(src).ip(), addr(dst).ip(), protocol::UDP);
        ip.hop_limit = 17;
        ip.tos = 0x28;
        let arriving = packet::udp_in(&ip, 4000, 53, b"through the stack");
        router.arrive(&arriving);
        let passed = router.passed_on();
        assert_eq!(passed.len(), 1);
        assert_eq!((passed[0].src, passed[0].dst, passed[0].hop_limit, passed[0].tos), (addr(src).ip(), addr(dst).ip(), 16, 0x28));
        assert_eq!(passed[0].transport, Transport::Udp(4000, 53, b"through the stack".to_vec()));
        assert!(router.answered().is_empty());
        let counted = router.stack.stats().ip();
        assert_eq!((counted.received, counted.forwarded, counted.delivered, router.stack.stats().dropped_total()), (1, 1, 0, 0));
        assert_eq!(router.stack.memory_used(), 0);
    }
}

#[test]
fn what_cannot_be_passed_on_is_dropped_and_its_sender_told() {
    let router = Router::plain();
    let datagram = |src: &str, dst: &str, hops: u8| {
        let mut ip = Ip::new(addr(src).ip(), addr(dst).ip(), protocol::UDP);
        ip.hop_limit = hops;
        packet::udp_in(&ip, 4000, 53, b"data")
    };
    // It has no hops left.
    router.arrive(&datagram("10.0.0.2:1", "10.0.1.2:1", 1));
    router.arrive(&datagram("[fd00::2]:1", "[fd01::2]:1", 1));
    let answers = router.answered();
    assert_eq!((router.drops(DropReason::HopLimit), answers.len()), (2, 2));
    assert!(matches!(answers[0].transport, Transport::Icmpv4(icmpv4::Message::TimeExceeded { code: icmpv4::time_exceeded::HOPS }, _)));
    assert!(matches!(answers[1].transport, Transport::Icmpv6(icmpv6::Message::TimeExceeded { code: icmpv6::time_exceeded::HOPS }, _)));
    assert_eq!((answers[0].src, answers[0].dst), ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()));
    // No route leads to where it goes.
    router.arrive(&datagram("10.0.0.3:1", "198.51.100.1:1", 9));
    router.arrive(&datagram("[fd00::3]:1", "[2001:db8::1]:1", 9));
    let answers = router.answered();
    assert_eq!(router.drops(DropReason::NoRoute), 2);
    assert!(matches!(answers[0].transport, Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::NETWORK, .. }, _)));
    assert!(matches!(answers[1].transport, Transport::Icmpv6(icmpv6::Message::DestinationUnreachable { code: icmpv6::unreachable::NO_ROUTE }, _)));
    // What is meant for one link stays there, without a word.
    router.arrive(&datagram("10.0.0.4:1", "169.254.7.7:1", 9));
    router.arrive(&datagram("[fe80::4]:1", "[fd01::2]:1", 9));
    router.arrive(&datagram("[fd00::4]:1", "[ff05::7]:1", 9));
    router.arrive(&datagram("10.0.0.4:1", "239.1.1.1:1", 9));
    assert_eq!(router.drops(DropReason::NotLocal), 4);
    assert!(router.answered().is_empty() && router.passed_on().is_empty());
    // An interface that does not pass packets on drops what is not for the stack.
    let stack = Stack::builder().build(Instant::ZERO);
    let interface = stack.add_interface(Interface::ip()).unwrap();
    interface.add_address("10.0.0.1/24".parse().unwrap()).unwrap();
    stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
    interface.port(0).input(Instant::ZERO, [Received::borrowed(&datagram("10.0.0.2:1", "10.0.1.2:1", 9))]);
    assert_eq!((stack.stats().dropped(DropReason::NotLocal), interface.port(0).waiting()), (1, 0));
}

#[test]
fn a_packet_that_is_too_large_for_the_way_out_is_cut_or_its_sender_told() {
    let router = Router::new(Interface::ip(), Interface::ip().mtu(1300));
    let data: Vec<u8> = (0..1400u32).map(|index| index as u8).collect();
    // An IPv4 packet that may be cut goes on in fragments, each with one hop less.
    let whole = udp(addr("10.0.0.2:4000"), addr("10.0.1.2:53"), &data);
    router.arrive(&whole);
    let fragments = router.sent(&router.far);
    assert_eq!(fragments.iter().map(|sent| sent.bytes.len()).collect::<Vec<_>>(), [1300, 148]);
    let mut payload = Vec::new();
    for (index, sent) in fragments.iter().enumerate() {
        let header = ipv4::Header::parse(&sent.bytes, true).unwrap();
        assert_eq!((header.fragment_offset, header.more_fragments, header.ttl), (payload.len(), index == 0, 63));
        payload.extend_from_slice(&sent.bytes[20..]);
    }
    assert_eq!(payload[..], whole[20..]);
    assert_eq!(router.stack.stats().ip().forwarded, 2);
    // One that may not be cut: its sender is told what the way out takes.
    let mut ip = Ip::new("10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap(), protocol::UDP);
    ip.dont_fragment = true;
    router.arrive(&packet::udp_in(&ip, 4000, 53, &data));
    let answers = router.answered();
    assert_eq!(answers[0].transport.clone(), match &answers[0].transport {
        Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu: 1300 }, quote) => Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu: 1300 }, quote.clone()),
        other => panic!("{other:?}"),
    });
    // IPv6 packets are never cut on the way.
    router.arrive(&udp(addr("[fd00::2]:4000"), addr("[fd01::2]:53"), &data));
    let answers = router.answered();
    assert!(matches!(answers[0].transport, Transport::Icmpv6(icmpv6::Message::PacketTooBig { mtu: 1300 }, _)));
    assert_eq!(router.drops(DropReason::TooBig), 2);
    assert!(router.passed_on().is_empty());
}

#[test]
fn a_segment_is_passed_on_whole_where_the_device_takes_it_and_in_packets_where_not() {
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    for takes in [true, false] {
        let far = if takes { Interface::ip().offload(offload) } else { Interface::ip() };
        let router = Router::new(Interface::ip().offload(offload), far);
        // A segment of four packets' worth of data, as a device hands it over: one header,
        // and the checksum left to be finished.
        let mut segment = Tcp::new(addr("10.0.0.2:4000"), addr("10.0.1.2:80"));
        segment.flags = Flags::ACK;
        segment.seq = 1000;
        segment.data = (0..5000u32).map(|index| (index * 3) as u8).collect();
        let mut bytes = segment.build();
        let pseudo = Ip::new("10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap(), protocol::TCP).pseudo(bytes.len() - 20).fold();
        bytes[36..38].copy_from_slice(&pseudo.to_be_bytes());
        let gso = Gso { kind: GsoKind::Tcp4 { ecn: false }, segment_size: 1400, header_len: 40 };
        let frame = Received { checksum: Checksum::Partial { start: 20, offset: 16 }, gso: Some(gso), ..Received::owned(Bytes::from(bytes)) };
        router.near.input(router.now, [frame]);
        let sent = router.sent(&router.far);
        if takes {
            assert_eq!(sent.len(), 1);
            assert_eq!((sent[0].gso, sent[0].partial, sent[0].bytes.len()), (Some(gso), true, 5040));
        } else {
            assert_eq!(sent.iter().map(|packet| packet.bytes.len()).collect::<Vec<_>>(), [1440, 1440, 1440, 840]);
            assert!(sent.iter().all(|packet| packet.gso.is_none()));
        }
        // Either way the packets carry the data in order, with sums that are right.
        let mut data = Vec::new();
        let mut next = 1000u32;
        for packet in &sent {
            let parsed = packet.parse();
            assert_eq!(parsed.hop_limit, 63);
            let Transport::Tcp(read) = parsed.transport else { panic!() };
            assert_eq!(read.seq, next);
            next += read.data.len() as u32;
            data.extend_from_slice(&read.data);
        }
        assert!(data == segment.data);
    }
}

#[test]
fn a_packet_that_is_passed_on_to_an_ethernet_waits_for_its_neighbor() {
    let own = Address([2, 0, 0, 0, 1, 1]);
    let mut router = Router::new(Interface::ip(), Interface::ethernet(own).conflict_detection(false));
    router.sleep(Duration::from_secs(3));
    router.sent(&router.far);
    let datagram = udp(addr("10.0.0.2:4000"), addr("10.0.1.2:53"), b"for a neighbor");
    router.arrive(&datagram);
    // The neighbor is asked for; when it answers, the packet goes to it.
    let sent = router.sent(&router.far);
    assert_eq!(sent.len(), 1);
    assert_eq!(arp::Packet::parse(sent[0].ethernet().1).unwrap().target_protocol, "10.0.1.2".parse::<std::net::Ipv4Addr>().unwrap());
    let neighbor = Address([2, 0, 0, 0, 1, 2]);
    let reply = arp::Packet { operation: arp::Operation::Reply, sender_hardware: neighbor, sender_protocol: "10.0.1.2".parse().unwrap(), target_hardware: own, target_protocol: "10.0.1.1".parse().unwrap() };
    router.far.input(router.now, [Received::borrowed(&packet::arp(own, &reply))]);
    let sent = router.sent(&router.far);
    assert_eq!((sent.len(), sent[0].ethernet().0.dst), (1, neighbor));
    assert_eq!(packet::parse(sent[0].ethernet().1).transport, Transport::Udp(4000, 53, b"for a neighbor".to_vec()));
    // A neighbor that never answers: the host that sent the packet is told so.
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.1.3:53"), b"for nobody"));
    router.sleep(Duration::from_secs(4));
    let answers = router.answered();
    assert_eq!(answers.len(), 1);
    assert_eq!((answers[0].src, answers[0].dst), ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()));
    assert!(matches!(answers[0].transport, Transport::Icmpv4(icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::HOST, .. }, _)));
    assert_eq!(router.sent(&router.far).len(), 3, "the neighbor was asked three times");
    assert_eq!((router.drops(DropReason::Neighbor), router.stack.memory_used()), (1, 0));
    let _ = &router.far_interface;
}
