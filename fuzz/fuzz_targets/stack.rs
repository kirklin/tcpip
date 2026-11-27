//! A whole stack on arbitrary input: frames, segments aimed at its connections, datagrams
//! and echo messages whole and in fragments, packets for other hosts, calls on its sockets
//! and steps of time, in any order, with hooks that change, drop and take packets and a
//! capture that comes and goes. Nothing may panic, the memory the stack counts stays below
//! its limit, a capture sees every frame that arrives, and when everything is closed and time
//! has passed, nothing is left.

#![no_main]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use tcpip::capture::{Capture, Direction};
use tcpip::ip::hook::Packet;
use tcpip::tcp::Algorithm;
use tcpip::wire::icmpv4;
use tcpip::wire::tcp::{Flags, Options};
use tcpip::{Datagram, Hook, IcmpSocket, Instant, Interface, ListenOptions, Local, Pings, RawSocket, Received, Route, Stack, TcpListener, TcpOptions, TcpStream, UdpOptions, UdpSocket, Verdict};
use tcpip_sim::packet::{self, Ip, Sent, Tcp, Transport};

/// The memory the stack may count.
const LIMIT: u64 = 4 << 20;

/// Reads the input as a script.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.byte()?, self.byte()?]))
    }

    fn bytes(&mut self, len: usize) -> &[u8] {
        let (taken, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

/// What the stack last said on a connection: where its stream is and what it expects.
#[derive(Clone, Copy, Default)]
struct Seen {
    seq: u32,
    ack: u32,
}

/// A hook that does one thing at one of the five points, as the script last told it to.
#[derive(Default)]
struct Meddler(AtomicU16);

impl Meddler {
    fn act(&self, point: u16, packet: &mut Packet<'_>) -> Verdict {
        let told = self.0.load(Ordering::Relaxed);
        if told & 7 != point {
            return Verdict::Accept;
        }
        // An address of the family of the packet: the stack's own, a host behind it, or one
        // that is nowhere.
        let address = |choice: u16, v4: bool| -> IpAddr {
            match (choice % 3, v4) {
                (0, true) => LOCAL.parse().unwrap(),
                (1, true) => BEHIND.parse().unwrap(),
                (_, true) => "198.51.100.9".parse().unwrap(),
                (0, false) => "fd00::1".parse().unwrap(),
                (_, false) => "2001:db8::9".parse().unwrap(),
            }
        };
        let v4 = packet.src().is_ipv4();
        match told >> 3 & 7 {
            0 => return Verdict::Drop,
            1 => return Verdict::Taken,
            2 => packet.set_src(address(told >> 6, v4)),
            3 => packet.set_dst(address(told >> 6, v4)),
            4 => drop(packet.set_src_port(told >> 6)),
            5 => drop(packet.set_dst_port(told >> 6)),
            6 => {
                packet.set_tos((told >> 6) as u8);
                packet.set_hop_limit((told >> 8) as u8);
            }
            _ => {
                let whole = packet.to_vec();
                assert_eq!(whole.len(), packet.len());
                let _ = (packet.arrived_on(), packet.leaves_through(), packet.src_port(), packet.dst_port(), packet.protocol());
            }
        }
        Verdict::Accept
    }
}

impl Hook for Meddler {
    fn prerouting(&self, packet: &mut Packet<'_>) -> Verdict {
        self.act(0, packet)
    }

    fn input(&self, packet: &mut Packet<'_>) -> Verdict {
        self.act(1, packet)
    }

    fn forward(&self, packet: &mut Packet<'_>) -> Verdict {
        self.act(2, packet)
    }

    fn output(&self, packet: &mut Packet<'_>) -> Verdict {
        self.act(3, packet)
    }

    fn postrouting(&self, packet: &mut Packet<'_>) -> Verdict {
        self.act(4, packet)
    }
}

struct World {
    stack: Stack,
    port: tcpip::Port,
    /// The interface that passes packets on, and the one with a small MTU that they leave
    /// through.
    inner: (tcpip::Interface, tcpip::Port),
    far: tcpip::Port,
    meddler: Arc<Meddler>,
    hooked: bool,
    /// A capture of the first interface or of the one that passes packets on.
    capture: Option<(Capture, bool)>,
    first: tcpip::Interface,
    now: Instant,
    listeners: Vec<TcpListener>,
    streams: Vec<TcpStream>,
    datagrams: Vec<UdpSocket>,
    pings: Option<Pings>,
    echoes: Vec<IcmpSocket>,
    raws: Vec<RawSocket>,
    /// The connections the stack has sent segments on, by the peer's and the stack's port.
    seen: Vec<((u16, u16), Seen)>,
}

const PEER: &str = "10.0.0.2";
const LOCAL: &str = "10.0.0.1";
/// A host on the link of the interface that passes packets on, and one behind the stack.
const INSIDE: &str = "10.2.0.2";
const BEHIND: &str = "10.1.0.9";

impl World {
    fn new() -> World {
        let now = Instant::ZERO;
        let stack = Stack::builder().seed([9; 32]).memory_limit(LIMIT).shards(4).max_connections(64).max_closed_connections(8).build(now);
        let interface = stack.add_interface(Interface::ip().any_address(true)).unwrap();
        interface.add_address(format!("{LOCAL}/24").parse().unwrap()).unwrap();
        stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
        let port = interface.port(0);
        let inner = stack.add_interface(Interface::ip().forwarding(true)).unwrap();
        inner.add_address("10.2.0.1/24".parse().unwrap()).unwrap();
        let far = stack.add_interface(Interface::ip().mtu(576)).unwrap();
        far.add_address("10.1.0.1/24".parse().unwrap()).unwrap();
        let (inner_port, far) = (inner.port(0), far.port(0));
        World {
            stack,
            port,
            inner: (inner, inner_port),
            far,
            meddler: Arc::default(),
            hooked: false,
            capture: None,
            first: interface,
            now,
            listeners: Vec::new(),
            streams: Vec::new(),
            datagrams: Vec::new(),
            pings: None,
            echoes: Vec::new(),
            raws: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// Takes what the stack has sent and notes where its connections are.
    fn collect(&mut self) {
        let (now, seen) = (self.now, &mut self.seen);
        // What leaves through the other interfaces is only taken away.
        self.inner.1.output(now, &mut |_| {});
        self.far.output(now, &mut |packets| {
            for packet in packets {
                assert!(packet.gso.is_some() || Sent::of(packet).bytes.len() <= 576, "a packet that the interface does not carry");
            }
        });
        self.port.output(now, &mut |packets| {
            for packet in packets {
                let parsed = Sent::of(packet).parse();
                if let Transport::Tcp(segment) = parsed.transport {
                    let key = (segment.dst_port, segment.src_port);
                    let state = Seen { seq: segment.seq.wrapping_add(segment.seq_len()), ack: segment.ack };
                    match seen.iter().position(|(known, _)| *known == key) {
                        Some(index) => seen[index].1 = state,
                        None if seen.len() < 16 => seen.push((key, state)),
                        None => {}
                    }
                }
            }
        });
        // A capture has seen what left as well; it is read to the end every time.
        if let Some((capture, _)) = &self.capture {
            while capture.try_recv().is_some() {}
            assert_eq!(capture.missed(), 0);
        }
        assert!(self.stack.memory_used() <= LIMIT + (64 << 10), "{} bytes counted", self.stack.memory_used());
        assert!(self.stack.connection_count() <= 64);
    }

    fn inject(&mut self, frame: &[u8]) {
        self.port.input(self.now, [Received::borrowed(frame)]);
        self.saw(false, frame);
        self.collect();
    }

    /// Hands a frame to the interface that passes packets on.
    fn inject_inside(&mut self, frame: &[u8]) {
        self.inner.1.input(self.now, [Received::borrowed(frame)]);
        self.saw(true, frame);
        self.collect();
    }

    /// A capture of the interface a frame arrived on has it as the first it has not read.
    fn saw(&self, inside: bool, frame: &[u8]) {
        if let Some((capture, of_inside)) = &self.capture
            && *of_inside == inside
        {
            let captured = capture.try_recv().expect("the capture has seen the frame");
            assert_eq!((captured.direction, &captured.frame[..], captured.at), (Direction::In, frame, self.now));
        }
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(timer) = self.stack.next_timer().filter(|timer| *timer <= end) {
            self.now = self.now.max(timer);
            self.stack.advance(self.now);
            self.collect();
        }
        self.now = end;
        self.stack.advance(end);
        self.collect();
    }
}

/// One of the congestion controls.
fn algorithm(choice: u8) -> Algorithm {
    match choice % 3 {
        0 => Algorithm::Reno,
        1 => Algorithm::Cubic,
        _ => Algorithm::Bbr,
    }
}

fn run(input: &[u8]) {
    let mut input = Input(input);
    let mut world = World::new();
    let peer_ports = [40_000u16, 40_001, 40_002];
    let local_ports = [80u16, 81, 443];
    while let Some(op) = input.byte() {
        match op % 19 {
            16 => {
                // The hooks are told what to do, or put in place or taken away.
                let Some(told) = input.word() else { break };
                world.meddler.0.store(told, Ordering::Relaxed);
                if told & 7 == 7 {
                    world.hooked = !world.hooked;
                    world.stack.set_hooks(if world.hooked { vec![world.meddler.clone()] } else { Vec::new() });
                }
            }
            17 => {
                // A capture begins or ends.
                let choice = input.byte().unwrap_or(0);
                world.collect();
                world.capture = match world.capture.take() {
                    Some(_) => None,
                    None => {
                        let inside = choice & 1 != 0;
                        let capture = world.stack.capture(if inside { &world.inner.0 } else { &world.first }).unwrap();
                        Some((capture, inside))
                    }
                };
            }
            18 => {
                // A packet for a host behind the stack, or for the stack, arrives on the
                // interface that passes packets on: whole, in fragments, or as a segment
                // for a device to cut.
                let (Some(choice), Some(len), Some(hops)) = (input.byte(), input.word(), input.byte()) else { break };
                let len = usize::from(len) % 3000;
                let src = SocketAddr::new(INSIDE.parse().unwrap(), peer_ports[usize::from(choice) % 3]);
                let dst_addr = match choice >> 2 & 3 {
                    0 | 1 => BEHIND,
                    2 => "10.2.0.1",
                    _ => "203.0.113.5",
                };
                let dst = SocketAddr::new(dst_addr.parse().unwrap(), local_ports[usize::from(choice >> 4) % 3]);
                let protocol = if choice & 0x40 == 0 { 17 } else { 6 };
                let mut ip = Ip::new(src.ip(), dst.ip(), protocol);
                ip.hop_limit = if hops & 0x80 == 0 { 64 } else { hops & 3 };
                ip.dont_fragment = hops & 0x40 != 0;
                if hops & 0x20 != 0 {
                    // A record of the route, which is not repeated in fragments, and a
                    // source route, which is.
                    ip.options = vec![7, 7, 4, 0, 0, 0, 0, 131, 7, 4, 10, 1, 0, 9, 0, 0];
                }
                let mut whole = if protocol == 17 {
                    packet::udp_in(&ip, src.port(), dst.port(), &vec![0x77u8; len])
                } else {
                    let mut segment = Tcp::new(src, dst);
                    segment.ip = ip.clone();
                    segment.flags = Flags::ACK;
                    segment.data = vec![0x77u8; len];
                    segment.build()
                };
                if choice & 0x80 != 0 && protocol == 6 && len > 600 {
                    // As a device hands a segment over: the checksum field holds the sum of
                    // the pseudo header, and the rest is left to whoever cuts it.
                    let header_len = (whole.len() - len) as u16;
                    let start = header_len - 20;
                    let at = usize::from(start) + 16;
                    let pseudo = !ip.pseudo(whole.len() - usize::from(start)).checksum();
                    whole[at..at + 2].copy_from_slice(&pseudo.to_be_bytes());
                    let gso = xtun_wire::Gso { kind: xtun_wire::GsoKind::Tcp4 { ecn: false }, header_len, segment_size: 100 + u16::from(hops) * 4 };
                    let checksum = xtun_wire::Checksum::Partial { start, offset: 16 };
                    world.inner.1.input(world.now, [Received { data: tcpip::Data::Borrowed(&whole), checksum, gso: Some(gso) }]);
                    world.saw(true, &whole);
                    world.collect();
                } else if hops & 0x10 != 0 {
                    for piece in packet::fragments(&whole, 256, u32::from(hops)) {
                        world.inject_inside(&piece);
                    }
                } else {
                    world.inject_inside(&whole);
                }
            }
            0 => {
                let len = usize::from(input.byte().unwrap_or(0));
                let frame = input.bytes(len).to_vec();
                world.inject(&frame);
            }
            1 | 2 | 3 => {
                // A segment between a peer port and a local port, at sequence numbers near
                // where the connection is, if the stack has said where that is.
                let (Some(choice), Some(flags), Some(near), Some(window)) = (input.byte(), input.byte(), input.word(), input.word()) else { break };
                let key = (peer_ports[usize::from(choice) % 3], local_ports[usize::from(choice >> 2) % 3]);
                let seen = world.seen.iter().find(|(known, _)| *known == key).map(|(_, seen)| *seen).unwrap_or_default();
                let len = usize::from(input.byte().unwrap_or(0)) * if choice & 0x80 != 0 { 8 } else { 1 };
                let mut segment = Tcp::new(SocketAddr::new(PEER.parse().unwrap(), key.0), SocketAddr::new(LOCAL.parse().unwrap(), key.1));
                // Mostly exactly where the stack expects it, sometimes a little off.
                let (off_seq, off_ack) = if near & 0x8000 == 0 { (0, 0) } else { (u32::from(near & 0x00ff).wrapping_sub(64), u32::from(near >> 8 & 0x3f).wrapping_sub(32)) };
                segment.seq = seen.ack.wrapping_add(off_seq);
                segment.ack = seen.seq.wrapping_add(off_ack);
                segment.flags = Flags(flags);
                segment.window = window;
                segment.data = input.bytes(len).to_vec();
                if flags & Flags::SYN.0 != 0 {
                    segment.options = Options { mss: Some(536 + window % 1000), window_scale: (choice & 0x40 != 0).then_some(choice % 15), sack_permitted: choice & 0x20 != 0, ..Options::default() };
                }
                if choice & 0x10 != 0 {
                    segment.options.timestamp = Some((world.now.as_millis() as u32, near.into()));
                }
                if choice & 0x08 != 0 && flags & Flags::SYN.0 == 0 {
                    // Reports of data beyond what is acknowledged, or before it, of any shape.
                    let count = usize::from(window & 3);
                    for index in 0..count {
                        let (Some(start), Some(len)) = (input.word(), input.word()) else { break };
                        let left = segment.ack.wrapping_add(u32::from(start)).wrapping_sub(20_000);
                        segment.options.sack[index] = (left, left.wrapping_add(u32::from(len)));
                        segment.options.sack_count = index as u8 + 1;
                    }
                }
                world.inject(&segment.build());
            }
            4 => {
                let by = input.word().unwrap_or(1);
                // Up to a minute, or up to eighteen hours.
                let by = if by & 0x8000 == 0 { Duration::from_millis(u64::from(by)) } else { Duration::from_secs(u64::from(by & 0x7fff) * 2) };
                world.advance(by);
            }
            5 => {
                let choice = input.byte().unwrap_or(0);
                let local = match choice % 4 {
                    0 => Local::Any,
                    1 => Local::Addr(SocketAddr::new(LOCAL.parse().unwrap(), local_ports[usize::from(choice >> 2) % 3])),
                    _ => Local::Port(local_ports[usize::from(choice >> 2) % 3]),
                };
                let connection = TcpOptions { congestion: algorithm(choice >> 4), pacing: choice & 0x80 == 0, ..TcpOptions::default() };
                let options = ListenOptions { backlog: 4, connection, ..ListenOptions::default() };
                if world.listeners.len() < 4 {
                    world.listeners.extend(world.stack.tcp_listen(local, options).ok());
                }
            }
            6 => {
                let choice = input.byte().unwrap_or(0);
                let peer = SocketAddr::new(PEER.parse().unwrap(), peer_ports[usize::from(choice) % 3]);
                let local = (choice & 0x80 != 0).then(|| SocketAddr::new(LOCAL.parse().unwrap(), local_ports[usize::from(choice >> 2) % 3]));
                let options = TcpOptions { nodelay: choice & 0x40 != 0, congestion: algorithm(choice >> 4), pacing: choice & 0x08 == 0, ..TcpOptions::default() };
                if world.streams.len() < 8 {
                    world.streams.extend(world.stack.tcp_connect(local, peer, options).into_stream().ok());
                }
                world.collect();
            }
            7 => {
                if let Some(index) = input.byte().map(usize::from).filter(|_| !world.listeners.is_empty()) {
                    let index = index % world.listeners.len();
                    if let Ok(incoming) = world.listeners[index].try_accept() {
                        match tcpip_sim::poll_once(incoming.accept()) {
                            Some(Ok(stream)) if world.streams.len() < 8 => world.streams.push(stream),
                            _ => {}
                        }
                    }
                    world.collect();
                }
            }
            8 => {
                let (Some(index), Some(len)) = (input.byte().map(usize::from), input.word()) else { break };
                if !world.streams.is_empty() {
                    let mut data = Bytes::from(vec![0x5au8; usize::from(len) * 4]);
                    let _ = world.streams[index % world.streams.len()].try_send(&mut data);
                    world.collect();
                }
            }
            9 => {
                if let Some(index) = input.byte().map(usize::from).filter(|_| !world.streams.is_empty()) {
                    let stream = &world.streams[index % world.streams.len()];
                    for _ in 0..(index / 16 + 1) {
                        let _ = stream.try_recv();
                    }
                    let _ = stream.info();
                    world.collect();
                }
            }
            10 => {
                if let Some(choice) = input.byte().map(usize::from).filter(|_| !world.streams.is_empty()) {
                    let index = choice % world.streams.len();
                    match choice / 64 {
                        0 => drop(world.streams.swap_remove(index)),
                        1 => world.streams[index].abort(),
                        2 => drop(world.streams[index].try_shutdown()),
                        _ => drop(world.streams[index].set_keepalive(Some(tcpip::tcp::Keepalive { idle: Duration::from_secs(5), interval: Duration::from_secs(1), probes: 2 }))),
                    }
                    world.collect();
                }
            }
            11 => {
                if let Some(index) = input.byte().map(usize::from).filter(|_| !world.listeners.is_empty()) {
                    drop(world.listeners.swap_remove(index % world.listeners.len()));
                    world.collect();
                }
            }
            12 => {
                // A socket for datagrams, for echo requests or for packets of a protocol is
                // opened or closed.
                let choice = input.byte().unwrap_or(0);
                match choice % 8 {
                    0..=2 if world.datagrams.len() < 4 => {
                        let local = match choice >> 3 & 3 {
                            0 => Local::Any,
                            1 => Local::Addr(SocketAddr::new(LOCAL.parse().unwrap(), local_ports[usize::from(choice >> 5) % 3])),
                            2 => Local::Port(0),
                            _ => Local::Port(local_ports[usize::from(choice >> 5) % 3]),
                        };
                        let options = UdpOptions {
                            receive_buffer: if choice & 0x80 == 0 { 1 << 20 } else { 3000 },
                            send_buffer: if choice & 0x40 == 0 { 1 << 20 } else { 3000 },
                            receivers: 1 + usize::from(choice >> 5 & 1),
                            dont_fragment: choice & 0x20 != 0,
                            ..UdpOptions::default()
                        };
                        if let Ok(socket) = world.stack.udp_bind(local, options) {
                            if choice & 0x10 != 0 {
                                socket.connect(SocketAddr::new(PEER.parse().unwrap(), peer_ports[0]));
                            }
                            world.datagrams.push(socket);
                        }
                    }
                    0..=2 => drop(world.datagrams.swap_remove(usize::from(choice >> 3) % world.datagrams.len())),
                    3 => world.pings = if world.pings.is_some() { None } else { world.stack.pings().ok() },
                    4 | 5 if world.echoes.len() < 2 => world.echoes.extend(world.stack.icmp_bind((choice & 0x80 != 0).then(|| LOCAL.parse().unwrap())).ok()),
                    4 | 5 => drop(world.echoes.swap_remove(usize::from(choice >> 3) % world.echoes.len())),
                    _ if world.raws.len() < 2 => world.raws.extend(world.stack.raw_bind([1, 17, 132][usize::from(choice >> 3) % 3]).ok()),
                    _ => drop(world.raws.swap_remove(usize::from(choice >> 3) % world.raws.len())),
                }
            }
            13 => {
                // A datagram or an echo message arrives, whole or in fragments of any order.
                let (Some(choice), Some(len), Some(shape)) = (input.byte(), input.word(), input.byte()) else { break };
                let len = usize::from(len) % 5000;
                let data = vec![0xa5u8; len];
                let peer = SocketAddr::new(PEER.parse().unwrap(), peer_ports[usize::from(choice) % 3]);
                let local_addr = if choice & 0x40 == 0 { LOCAL } else { "192.0.2.7" };
                let local = SocketAddr::new(local_addr.parse().unwrap(), local_ports[usize::from(choice >> 2) % 3]);
                let id = world.echoes.first().map_or(7, IcmpSocket::id);
                let mut whole = match choice >> 4 & 3 {
                    0 | 1 => packet::udp(peer, local, &data),
                    2 => packet::echo_request(peer.ip(), local.ip(), id, u16::from(shape), &data),
                    _ => packet::icmpv4(&Ip::new(peer.ip(), local.ip(), 1), icmpv4::Message::EchoReply { id, seq: u16::from(shape) }, &data),
                };
                if choice & 0x80 != 0 && whole.len() > 30 {
                    whole[29] ^= shape | 1;
                }
                if shape & 0x80 == 0 {
                    world.inject(&whole);
                } else {
                    let size = (usize::from(shape & 0x0f) + 1) * 64;
                    let mut pieces = packet::fragments(&whole, size, u32::from(shape >> 4 & 3));
                    if shape & 0x40 != 0 {
                        pieces.reverse();
                    }
                    if shape & 0x20 != 0 {
                        pieces.pop();
                    }
                    if shape & 0x10 != 0 && pieces.len() > 1 {
                        // One of them reaches into its neighbour.
                        let overlapping = pieces[1].clone();
                        let mut moved = Ip::new(peer.ip(), local.ip(), whole[9]);
                        moved.id = u16::from(shape >> 4 & 3);
                        moved.more_fragments = true;
                        moved.fragment_offset = size / 2 & !7;
                        pieces.push(moved.build(&overlapping[20..]));
                    }
                    for piece in pieces {
                        world.inject(&piece);
                    }
                }
            }
            14 => {
                // A socket sends.
                let (Some(choice), Some(len)) = (input.byte(), input.word()) else { break };
                let len = usize::from(len) % 9000;
                let peer = SocketAddr::new(PEER.parse().unwrap(), peer_ports[usize::from(choice) % 3]);
                match choice >> 6 {
                    0 | 1 if !world.datagrams.is_empty() => {
                        let socket = &world.datagrams[usize::from(choice >> 2) % world.datagrams.len()];
                        let mut datagram = Datagram::to(peer, Bytes::from(vec![0x3cu8; len]));
                        if choice & 0x10 != 0 {
                            datagram.src = SocketAddr::new("192.0.2.7".parse().unwrap(), 53);
                        }
                        if choice & 0x20 != 0 {
                            datagram.segment_size = Some(1 + (len as u16 & 0x3ff));
                        }
                        let _ = socket.try_send(&[datagram.clone(), datagram]);
                    }
                    2 if !world.echoes.is_empty() => {
                        let socket = &world.echoes[usize::from(choice >> 2) % world.echoes.len()];
                        socket.set_hop_limit(choice | 1);
                        let _ = socket.try_send(peer.ip(), len as u16, Bytes::from(vec![0x3cu8; len]));
                    }
                    3 if !world.raws.is_empty() => {
                        // Only what no reader of packets looks into: a socket for ICMP or UDP
                        // would send messages that are none.
                        let socket = &world.raws[usize::from(choice >> 2) % world.raws.len()];
                        if socket.protocol() != 132 {
                            continue;
                        }
                        if choice & 0x10 == 0 {
                            let _ = socket.try_send(None, peer.ip(), Bytes::from(vec![0x3cu8; len]));
                        } else {
                            // A packet with a header of its own, sometimes longer or shorter
                            // than the header says.
                            let mut frame = Ip::new(LOCAL.parse().unwrap(), peer.ip(), 132).build(input.bytes(len.min(64)));
                            match choice & 3 {
                                0 => frame.push(0),
                                1 => drop(frame.pop()),
                                _ => {}
                            }
                            let _ = socket.try_send_packet(Bytes::from(frame));
                        }
                    }
                    _ => {}
                }
                world.collect();
            }
            _ => {
                // The sockets are read, and echo requests for other hosts are answered.
                let choice = input.byte().unwrap_or(0);
                for socket in &world.datagrams {
                    for end in 0..socket.receivers() {
                        let mut out = Vec::new();
                        let _ = socket.receiver(end).try_recv_many(&mut out, usize::from(choice % 8));
                        if choice & 0x80 != 0 {
                            for datagram in out {
                                let _ = socket.try_send(&[datagram.reply(datagram.payload.clone())]);
                            }
                        }
                    }
                    let _ = socket.take_error();
                }
                if let Some(pings) = &world.pings {
                    while let Ok(ping) = pings.try_recv() {
                        let _ = pings.reply(&ping);
                    }
                }
                for socket in &world.echoes {
                    let _ = socket.try_recv();
                }
                for socket in &world.raws {
                    let _ = socket.try_recv();
                }
                world.collect();
            }
        }
    }
    // Everything is closed. No peer answers any more: every connection gives up, lingers and
    // is gone, and with the last one the last byte of memory.
    world.listeners.clear();
    world.streams.clear();
    world.datagrams.clear();
    world.pings = None;
    world.echoes.clear();
    world.raws.clear();
    world.collect();
    world.capture = None;
    world.advance(Duration::from_secs(4 * 3600));
    assert_eq!(world.stack.connection_count(), 0, "connections are left");
    assert_eq!(world.stack.memory_used(), 0, "memory is still counted");
    assert_eq!(world.stack.next_timer(), None, "a timer is left");
}

fuzz_target!(|input: &[u8]| run(input));
