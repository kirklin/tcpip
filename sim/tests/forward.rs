//! Packets for other hosts are passed on, and the hooks of the application see every packet.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tcpip::ip::hook::Packet;
use tcpip::wire::ethernet::Address;
use tcpip::wire::tcp::Flags;
use tcpip::wire::{arp, icmpv4, icmpv6, ipv4, protocol};
use tcpip::{Datagram, DropReason, Hook, Instant, Interface, InterfaceBuilder, Local, Offload, Port, Received, Route, Stack, UdpOptions, Verdict};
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
fn a_packet_whose_checksum_is_left_to_be_finished_is_cut_with_it_finished() {
    let router = Router::new(Interface::ip(), Interface::ip().mtu(1300));
    let data: Vec<u8> = (0..1400u32).map(|index| index as u8).collect();
    // A datagram that may be cut, as a device hands it over: the sum of the pseudo header
    // where the checksum goes.
    let mut whole = udp(addr("10.0.0.2:4000"), addr("10.0.1.2:53"), &data);
    let expected = whole.clone();
    let pseudo = Ip::new("10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap(), protocol::UDP).pseudo(whole.len() - 20).fold();
    whole[26..28].copy_from_slice(&pseudo.to_be_bytes());
    router.near.input(router.now, [Received { checksum: Checksum::Partial { start: 20, offset: 6 }, ..Received::borrowed(&whole) }]);
    assert!(router.answered().is_empty(), "the sender asked for nothing like that");
    let fragments = router.sent(&router.far);
    assert_eq!(fragments.iter().map(|sent| (sent.bytes.len(), sent.partial)).collect::<Vec<_>>(), [(1300, false), (148, false)]);
    let payload: Vec<u8> = fragments.iter().flat_map(|sent| sent.bytes[20..].to_vec()).collect();
    assert_eq!(payload[..], expected[20..], "the checksum is right");
    assert_eq!(router.drops(DropReason::TooBig), 0);
}

#[test]
fn what_goes_to_no_address_is_not_passed_on() {
    let router = Router::plain();
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("0.0.0.0:53"), b"to nowhere"));
    router.arrive(&udp(addr("[fd00::2]:4000"), addr("[::]:53"), b"to nowhere"));
    assert!(router.passed_on().is_empty());
    assert_eq!(router.drops(DropReason::NotLocal), 2);
}

#[test]
fn no_error_is_sent_about_a_fragment_that_is_not_the_first() {
    let router = Router::plain();
    // A later fragment of a datagram, with no hops left.
    let mut ip = Ip::new("10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap(), protocol::UDP);
    ip.hop_limit = 1;
    ip.fragment_offset = 1480;
    router.arrive(&ip.build(&[0x0b, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(router.drops(DropReason::HopLimit), 1);
    assert!(router.answered().is_empty());
    // The first one is answered.
    ip.fragment_offset = 0;
    ip.more_fragments = true;
    router.arrive(&ip.build(&[0; 16]));
    assert_eq!(router.answered().len(), 1);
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
fn a_checksum_left_to_be_finished_beyond_the_end_of_the_packet_is_dropped() {
    for (src, dst, header) in [("10.0.0.2:4000", "10.0.1.2:53", 20u16), ("[fd00::2]:4000", "[fd01::2]:53", 40)] {
        for finishes in [false, true] {
            let far = Interface::ip().offload(Offload { tcp_segments: false, udp_segments: false, checksum: finishes });
            let router = Router::new(Interface::ip(), far);
            // A datagram in a frame with padding behind it, as the device hands it over:
            // the sum of the pseudo header where the checksum goes.
            let mut frame = udp(addr(src), addr(dst), b"ab");
            let at = usize::from(header) + 6;
            let pseudo = Ip::new(addr(src).ip(), addr(dst).ip(), protocol::UDP).pseudo(10).fold();
            frame[at..at + 2].copy_from_slice(&pseudo.to_be_bytes());
            frame.resize(frame.len() + 30, 0);
            // A checksum that would lie in the padding, or in the IP header.
            for (start, offset) in [(header, 16), (header - 4, 6)] {
                router.near.input(router.now, [Received { checksum: Checksum::Partial { start, offset }, ..Received::borrowed(&frame) }]);
            }
            assert!(router.passed_on().is_empty());
            assert_eq!(router.drops(DropReason::TransportHeader), 2);
            // One where the datagram has it goes on.
            router.near.input(router.now, [Received { checksum: Checksum::Partial { start: header, offset: 6 }, ..Received::borrowed(&frame) }]);
            let sent = router.sent(&router.far);
            assert_eq!((sent.len(), sent[0].partial), (1, finishes));
            assert_eq!(sent[0].parse().transport, Transport::Udp(4000, 53, b"ab".to_vec()));
            assert_eq!(router.stack.memory_used(), 0);
        }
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

/// What a test has a hook do with a packet at the point that is named.
type Act = Box<dyn Fn(&str, &mut Packet<'_>) -> Verdict + Send + Sync>;

/// A hook that notes where it is called and does what a test tells it to.
#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<String>>,
    act: Mutex<Option<Act>>,
    calls: AtomicUsize,
}

impl Recorder {
    fn at(&self, point: &str, packet: &mut Packet<'_>) -> Verdict {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let ports = packet.src_port().zip(packet.dst_port()).map_or(String::new(), |(src, dst)| format!(" {src}>{dst}"));
        self.seen.lock().unwrap().push(format!("{point} {}>{}{ports} in {:?} out {:?}", packet.src(), packet.dst(), packet.arrived_on(), packet.leaves_through()));
        match &*self.act.lock().unwrap() {
            Some(act) => act(point, packet),
            None => Verdict::Accept,
        }
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }

    fn act(&self, act: impl Fn(&str, &mut Packet<'_>) -> Verdict + Send + Sync + 'static) {
        *self.act.lock().unwrap() = Some(Box::new(act));
    }
}

impl Hook for Recorder {
    fn prerouting(&self, packet: &mut Packet<'_>) -> Verdict {
        self.at("prerouting", packet)
    }

    fn input(&self, packet: &mut Packet<'_>) -> Verdict {
        self.at("input", packet)
    }

    fn forward(&self, packet: &mut Packet<'_>) -> Verdict {
        self.at("forward", packet)
    }

    fn output(&self, packet: &mut Packet<'_>) -> Verdict {
        self.at("output", packet)
    }

    fn postrouting(&self, packet: &mut Packet<'_>) -> Verdict {
        self.at("postrouting", packet)
    }
}

#[test]
fn hooks_see_every_packet_at_the_points_of_its_way() {
    let router = Router::plain();
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    let socket = router.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    // A packet for the stack.
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"for the stack"));
    assert_eq!(hook.take(), ["prerouting 10.0.0.2>10.0.0.1 4000>53 in Some(1) out None", "input 10.0.0.2>10.0.0.1 4000>53 in Some(1) out None"]);
    // What the stack sends.
    let received = socket.try_recv().unwrap();
    socket.try_send(&[received.reply(Bytes::from_static(b"an answer"))]).unwrap();
    assert_eq!(hook.take(), ["output 10.0.0.1>10.0.0.2 53>4000 in None out Some(1)", "postrouting 10.0.0.1>10.0.0.2 53>4000 in None out Some(1)"]);
    assert_eq!(router.answered().len(), 1);
    // A packet that is passed on.
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.1.2:53"), b"for another host"));
    assert_eq!(hook.take(), [
        "prerouting 10.0.0.2>10.0.1.2 4000>53 in Some(1) out None",
        "forward 10.0.0.2>10.0.1.2 4000>53 in Some(1) out Some(2)",
        "postrouting 10.0.0.2>10.0.1.2 4000>53 in Some(1) out Some(2)",
    ]);
    assert_eq!(router.passed_on().len(), 1);
    // A hook that drops, and one that takes: the packet goes no further.
    hook.act(|point, packet| match (point, packet.dst_port()) {
        ("prerouting", Some(1)) => Verdict::Drop,
        ("forward", Some(2)) => Verdict::Taken,
        ("output", Some(3)) => Verdict::Drop,
        _ => Verdict::Accept,
    });
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:1"), b"dropped"));
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.1.2:2"), b"taken"));
    socket.try_send(&[Datagram::to(addr("10.0.0.2:3"), Bytes::from_static(b"not sent"))]).unwrap();
    assert_eq!(hook.take().len(), 4, "once before the routing, twice on the way through, once on the way out");
    assert_eq!(router.drops(DropReason::Filtered), 2, "what a hook took is not counted as dropped");
    assert!(router.passed_on().is_empty() && router.answered().is_empty());
    // Without hooks nothing is called.
    router.stack.set_hooks(Vec::new());
    let before = hook.calls.load(Ordering::Relaxed);
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.0.1:53"), b"unseen"));
    assert_eq!(hook.calls.load(Ordering::Relaxed), before);
}

#[test]
fn a_hook_sends_packets_elsewhere_and_gives_them_other_addresses() {
    let router = Router::plain();
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    let socket = router.stack.udp_bind(Local::Port(5353), UdpOptions::default()).unwrap();
    // What goes to port 53 of a host behind the stack arrives at a socket of the stack
    // instead; what the stack passes on leaves from the stack's own address; and what the
    // socket answers leaves as if it came from where the question went.
    hook.act(|point, packet| {
        match (point, packet.dst_port(), packet.src_port()) {
            ("prerouting", Some(53), _) => {
                packet.set_dst("10.0.0.1".parse().unwrap());
                packet.set_dst_port(5353);
            }
            ("postrouting", _, Some(5353)) => {
                packet.set_src("10.0.1.2".parse().unwrap());
                packet.set_src_port(53);
            }
            ("postrouting", _, _) if packet.arrived_on().is_some() => {
                let own: IpAddr = if packet.src().is_ipv4() { "10.0.1.1".parse().unwrap() } else { "fd01::1".parse().unwrap() };
                packet.set_src(own);
                packet.set_src_port(60_000);
                packet.set_hop_limit(99);
            }
            _ => {}
        }
        Verdict::Accept
    });
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.1.2:53"), b"a question"));
    let received = socket.try_recv().unwrap();
    assert_eq!((received.src, received.dst, &received.payload[..]), (addr("10.0.0.2:4000"), addr("10.0.0.1:5353"), &b"a question"[..]));
    // The hook before the routing saw the packet once: what it changed came in anew, and
    // was shown to the hooks behind it only.
    let seen = hook.take();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].starts_with("prerouting 10.0.0.2>10.0.1.2 4000>53") && seen[1].starts_with("input 10.0.0.2>10.0.0.1 4000>5353"));
    socket.try_send(&[received.reply(Bytes::from_static(b"its answer"))]).unwrap();
    let answers = router.answered();
    assert_eq!((answers[0].src, answers[0].dst), ("10.0.1.2".parse().unwrap(), "10.0.0.2".parse().unwrap()));
    assert_eq!(answers[0].transport, Transport::Udp(53, 4000, b"its answer".to_vec()), "with checksums that follow what was changed");
    // Packets that are passed on, over IPv4 and IPv6, leave from the stack's address.
    router.arrive(&udp(addr("10.0.0.2:4000"), addr("10.0.1.2:80"), b"passed on"));
    router.arrive(&udp(addr("[fd00::2]:4000"), addr("[fd01::2]:80"), b"passed on"));
    let passed = router.passed_on();
    assert_eq!(passed.len(), 2);
    assert_eq!((passed[0].src, passed[0].hop_limit), ("10.0.1.1".parse().unwrap(), 99));
    assert_eq!((passed[1].src, passed[1].hop_limit), ("fd01::1".parse().unwrap(), 99));
    assert!(passed.iter().all(|packet| packet.transport == Transport::Udp(60_000, 80, b"passed on".to_vec())));
    assert_eq!(router.stack.stats().dropped_total(), 0);
}

#[test]
fn hooks_see_a_packet_that_is_passed_on_with_the_hops_it_leaves_with() {
    // As netfilter shows it: the hop the stack makes is taken off before the hooks see the
    // packet, and the hops a hook gives it are those it leaves with, down to none at all.
    let router = Router::plain();
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    let hops = Arc::new(Mutex::new(Vec::new()));
    let noted = hops.clone();
    hook.act(move |point, packet| {
        noted.lock().unwrap().push((point.to_string(), packet.hop_limit()));
        if point == "forward" && packet.dst_port() == Some(9) {
            packet.set_hop_limit(0);
        }
        Verdict::Accept
    });
    for (src, dst) in [("10.0.0.2", "10.0.1.2"), ("fd00::2", "fd01::2")] {
        let mut ip = Ip::new(src.parse().unwrap(), dst.parse().unwrap(), protocol::UDP);
        ip.hop_limit = 17;
        router.arrive(&packet::udp_in(&ip, 4000, 53, b"looked at"));
        router.arrive(&packet::udp_in(&ip, 4000, 9, b"given no hops"));
    }
    let passed = router.passed_on();
    assert_eq!(passed.iter().map(|packet| packet.hop_limit).collect::<Vec<_>>(), [16, 0, 16, 0]);
    assert_eq!(passed[1].transport, Transport::Udp(4000, 9, b"given no hops".to_vec()), "with checksums that follow what was changed");
    let seen: Vec<(String, u8)> = std::mem::take(&mut *hops.lock().unwrap());
    let once = [("prerouting", 17), ("forward", 16), ("postrouting", 16), ("prerouting", 17), ("forward", 16), ("postrouting", 0)];
    let expected: Vec<(String, u8)> = once.iter().chain(&once).map(|(point, hops)| (point.to_string(), *hops)).collect();
    assert_eq!(seen, expected);
    assert_eq!((router.stack.stats().ip().forwarded, router.stack.stats().dropped_total()), (4, 0));
}

#[test]
fn a_hook_changes_what_a_device_finishes_the_checksum_of() {
    // The stack leaves the checksum of what it sends to the device; a hook that changes
    // the packet leaves it right for the device to finish.
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    let router = Router::new(Interface::ip().offload(offload), Interface::ip());
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    hook.act(|point, packet| {
        if point == "output" {
            packet.set_dst_port(9999);
            packet.set_tos(0x10);
        }
        Verdict::Accept
    });
    let socket = router.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let several = Datagram { segment_size: Some(1000), ..Datagram::to(addr("10.0.0.2:4000"), Bytes::from(vec![7u8; 3500])) };
    socket.try_send(&[several, Datagram::to(addr("[fd00::2]:4000"), Bytes::from_static(b"small"))]).unwrap();
    let sent = router.sent(&router.near);
    assert_eq!(sent.len(), 2);
    assert!(sent[0].partial && sent[0].gso.is_some() && sent[1].partial);
    // Reading the packets finishes their checksums as the device would, and checks them.
    assert_eq!(sent[0].parse().transport, Transport::Udp(53, 9999, vec![7u8; 3500]));
    assert_eq!((sent[1].parse().transport, sent[1].parse().tos), (Transport::Udp(53, 9999, b"small".to_vec()), 0x10));
}

#[test]
fn a_hook_sees_the_transport_header_behind_extension_headers_and_in_the_payload_of_a_raw_socket() {
    let router = Router::plain();
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    let protocols = Arc::new(Mutex::new(Vec::new()));
    let seen = protocols.clone();
    hook.act(move |point, packet| {
        if point == "output" {
            seen.lock().unwrap().push((packet.protocol(), packet.dst_port()));
            if packet.dst().is_ipv6() {
                packet.set_src("fd00::77".parse().unwrap());
            } else {
                packet.set_src("10.0.0.77".parse().unwrap());
                packet.set_dst_port(9999);
            }
        }
        Verdict::Accept
    });
    // A report of MLD, behind a header of hop-by-hop options.
    router.far_interface.join_group("ff05::1:3".parse().unwrap()).unwrap();
    let reports = router.sent(&router.far);
    assert!(!reports.is_empty());
    for report in &reports {
        let parsed = report.parse();
        assert_eq!((parsed.src, parsed.protocol), ("fd00::77".parse().unwrap(), protocol::ICMPV6), "with the checksum that follows the address");
    }
    // A datagram that a raw socket makes, header and all, in its payload.
    let raw = router.stack.raw_bind(protocol::UDP).unwrap();
    let datagram = udp(addr("10.0.1.1:4000"), addr("10.0.1.2:53"), b"made by hand");
    raw.try_send(Some("10.0.1.1".parse().unwrap()), "10.0.1.2".parse().unwrap(), Bytes::copy_from_slice(&datagram[20..])).unwrap();
    let sent = router.passed_on();
    assert_eq!((sent[0].src, sent[0].transport.clone()), ("10.0.0.77".parse().unwrap(), Transport::Udp(4000, 9999, b"made by hand".to_vec())));
    assert_eq!(&protocols.lock().unwrap()[..], [(protocol::ICMPV6, None), (protocol::UDP, Some(53))]);
}

#[test]
fn a_packet_a_raw_socket_makes_whole_passes_the_hooks() {
    let mut router = Router::plain();
    let hook = Arc::new(Recorder::default());
    router.stack.set_hooks(vec![hook.clone()]);
    hook.act(|point, packet| if point == "output" && packet.dst_port() == Some(9) { Verdict::Drop } else { Verdict::Accept });
    let raw = router.stack.raw_bind(132).unwrap();
    let whole = |dst: &str, port: u16| {
        let mut packet = udp(addr("10.0.1.1:4000"), SocketAddr::new(dst.parse().unwrap(), port), b"whole");
        packet[10..12].copy_from_slice(&[0, 0]);
        Bytes::from(packet)
    };
    raw.try_send_packet(whole("10.0.1.2", 53)).unwrap();
    raw.try_send_packet(whole("10.0.1.2", 9)).unwrap();
    let sent = router.passed_on();
    assert_eq!((sent.len(), sent[0].transport.clone()), (1, Transport::Udp(4000, 53, b"whole".to_vec())));
    assert_eq!(router.drops(DropReason::Filtered), 1);
    assert!(hook.take().iter().any(|seen| seen.starts_with("output 10.0.1.1>10.0.1.2 4000>9")));
    // To the stack itself: what a raw socket of the stack gets has its header checksum.
    let to_self = router.stack.raw_bind(protocol::UDP).unwrap();
    raw.try_send_packet(whole("10.0.0.1", 53)).unwrap();
    router.sleep(Duration::ZERO);
    let looped = to_self.try_recv().unwrap();
    assert!(ipv4::Header::parse(&looped.packet, true).is_ok(), "the checksum of the header is written");
}
