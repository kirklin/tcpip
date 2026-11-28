//! A stack on an Ethernet link, on arbitrary input: frames of any kind, ARP and neighbor
//! discovery aimed at its addresses, router advertisements, queries about its groups, calls
//! that give it addresses and groups and send datagrams, and steps of time, in any order.
//! Nothing may panic, the memory the stack counts stays below its limit, and when every
//! socket is closed and time has passed, no memory is left counted.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use tcpip::wire::ethernet::{Address, ethertype};
use tcpip::wire::{arp, igmp, mld, ndp, protocol};
use tcpip::{Datagram, Instant, Interface, Local, Received, RouterAdvertisements, Stack, UdpOptions, UdpSocket};
use tcpip_sim::packet::{self, Ip};

/// The memory the stack may count.
const LIMIT: u64 = 4 << 20;
const OWN: Address = Address([2, 0, 0, 0, 0, 1]);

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

struct World {
    stack: Stack,
    interface: Interface,
    port: tcpip::Port,
    now: Instant,
    sockets: Vec<UdpSocket>,
}

impl World {
    fn new(choice: u8) -> World {
        let now = Instant::ZERO;
        let stack = Stack::builder().seed([choice; 32]).memory_limit(LIMIT).shards(2).build(now);
        let mut builder = Interface::ethernet(OWN).conflict_detection(choice & 1 == 0).accept_router_advertisements(choice & 2 != 0);
        if choice & 4 != 0 {
            builder = builder.any_address(true).proxy(["192.0.2.0/24".parse().unwrap(), "2001:db8::/64".parse().unwrap()]);
        }
        if choice & 8 != 0 {
            let advertised = RouterAdvertisements { prefixes: vec!["fd00::/64".parse().unwrap()], mtu: Some(1400), dns: vec!["fd00::53".parse().unwrap()], ..RouterAdvertisements::default() };
            builder = builder.router_advertisements(advertised);
        }
        let interface = stack.add_interface(builder).unwrap();
        interface.add_address("10.0.0.1/24".parse().unwrap()).unwrap();
        interface.add_address("fd00::1/64".parse().unwrap()).unwrap();
        let port = interface.port(0);
        World { stack, interface, port, now, sockets: Vec::new() }
    }

    fn collect(&mut self) {
        self.port.output(self.now, &mut |_| {});
        assert!(self.stack.memory_used() <= LIMIT + (64 << 10), "{} bytes counted", self.stack.memory_used());
    }

    fn inject(&mut self, frame: &[u8]) {
        self.port.input(self.now, [Received::borrowed(frame)]);
        self.collect();
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        // No more steps than a link that advertises takes in the longest time there is.
        for _ in 0..4096 {
            let Some(timer) = self.stack.next_timer().filter(|timer| *timer <= end) else { break };
            self.now = self.now.max(timer);
            self.stack.advance(self.now);
            self.collect();
        }
        self.now = end;
        self.stack.advance(end);
        self.collect();
    }
}

/// One of a few hardware addresses, the stack's own among them.
fn hardware(choice: u8) -> Address {
    match choice % 5 {
        0 => OWN,
        1 => Address::BROADCAST,
        other => Address([2, 0, 0, 0, 0, other]),
    }
}

/// One of a few IPv4 addresses: the stack's, neighbors, one it stands in for, none.
fn v4(choice: u8) -> Ipv4Addr {
    ["10.0.0.1", "10.0.0.2", "10.0.0.3", "192.0.2.7", "0.0.0.0", "10.0.0.255"][usize::from(choice) % 6].parse().unwrap()
}

/// One of a few IPv6 addresses.
fn v6(choice: u8) -> Ipv6Addr {
    ["fd00::1", "fd00::2", "fe80::2", "2001:db8::7", "::", "ff02::1", "ff02::2", "ff02::1:ff00:1"][usize::from(choice) % 8].parse().unwrap()
}

fn run(input: &[u8]) {
    let mut input = Input(input);
    let mut world = World::new(input.byte().unwrap_or(0));
    while let Some(op) = input.byte() {
        match op % 12 {
            0 => {
                let len = usize::from(input.byte().unwrap_or(0));
                let frame = input.bytes(len).to_vec();
                world.inject(&frame);
            }
            1 => {
                // ARP between any two of the addresses.
                let (Some(a), Some(b), Some(c)) = (input.byte(), input.byte(), input.byte()) else { break };
                let packet = arp::Packet {
                    operation: if a & 0x80 == 0 { arp::Operation::Request } else { arp::Operation::Reply },
                    sender_hardware: hardware(a),
                    sender_protocol: v4(b),
                    target_hardware: hardware(c),
                    target_protocol: v4(c >> 3),
                };
                world.inject(&packet::arp(hardware(b >> 4), &packet));
            }
            2 => {
                // Solicitations and advertisements of neighbors.
                let (Some(a), Some(b), Some(c)) = (input.byte(), input.byte(), input.byte()) else { break };
                let link = (a & 0x40 != 0).then(|| hardware(c));
                let (src, dst, target) = (v6(a), v6(b), v6(c));
                if target.is_multicast() {
                    continue;
                }
                let message = if a & 0x80 == 0 {
                    ndp::Message::NeighborSolicit { target, options: ndp::Options { source_link: link, ..ndp::Options::default() } }
                } else {
                    ndp::Message::NeighborAdvert { router: b & 0x80 != 0, solicited: b & 0x40 != 0, overriding: b & 0x20 != 0, target, options: ndp::Options { target_link: link, ..ndp::Options::default() } }
                };
                let mut packet = packet::ndp(src, dst, &message);
                if c & 0x80 != 0 {
                    packet[7] = c;
                }
                world.inject(&packet::in_frame(hardware(b >> 3), hardware(a >> 3), &packet));
            }
            3 => {
                // Routers ask and tell.
                let (Some(a), Some(lifetime), Some(valid)) = (input.byte(), input.word(), input.word()) else { break };
                let src: Ipv6Addr = if a & 1 == 0 { "fe80::fe".parse().unwrap() } else { v6(a >> 1) };
                let message = if a & 0x80 == 0 {
                    let prefix = ndp::PrefixInformation {
                        prefix: if a & 0x40 == 0 { "2001:db8:1::".parse().unwrap() } else { "fd00::".parse().unwrap() },
                        prefix_len: if a & 0x20 == 0 { 64 } else { a },
                        on_link: a & 0x10 != 0,
                        autonomous: a & 0x08 == 0,
                        valid_lifetime: u32::from(valid) * 4,
                        preferred_lifetime: u32::from(valid >> (a & 3)),
                    };
                    let options = ndp::Options {
                        source_link: Some(hardware(a >> 2)),
                        mtu: (a & 4 != 0).then_some(u32::from(lifetime)),
                        prefixes: [prefix].into_iter().collect(),
                        dns: [ndp::DnsServers { lifetime: u32::from(lifetime), servers: [v6(a >> 4)].into_iter().collect() }].into_iter().collect(),
                        ..ndp::Options::default()
                    };
                    ndp::Message::RouterAdvert { hop_limit: a, managed: false, other: false, lifetime, reachable_time: 0, retransmit_time: 0, options }
                } else {
                    ndp::Message::RouterSolicit { options: ndp::Options { source_link: (a & 2 != 0).then(|| hardware(a >> 2)), ..ndp::Options::default() } }
                };
                let dst = if a & 0x80 == 0 { "ff02::1" } else { "ff02::2" };
                world.inject(&packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), hardware(2 + (a & 1)), &packet::ndp(src, dst.parse().unwrap(), &message)));
            }
            4 => {
                // Queries about groups, in every version.
                let (Some(a), Some(wait)) = (input.byte(), input.byte()) else { break };
                let max_response = Duration::from_millis(u64::from(wait) * 100);
                if a & 0x80 == 0 {
                    let version = [igmp::Version::V1, igmp::Version::V2, igmp::Version::V3][usize::from(a) % 3];
                    let group = if a & 0x40 == 0 { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::new(239, 1, 2, a & 3) };
                    let mut body = Vec::new();
                    igmp::Message::Query { version, max_response, group }.emit(&mut body);
                    let packet = Ip::new("10.0.0.254".parse().unwrap(), igmp::ALL_HOSTS.into(), protocol::IGMP).build(&body);
                    world.inject(&packet::in_frame(Address::BROADCAST, hardware(2), &packet));
                } else {
                    let group = if a & 0x40 == 0 { Ipv6Addr::UNSPECIFIED } else { Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, u16::from(a & 3)) };
                    let mut body = Vec::new();
                    mld::Message::Query { version2: a & 1 == 0, max_response, group }.emit(&mut body);
                    let mut ip = Ip::new(v6(2 + (a >> 1 & 1)).into(), mld::ALL_NODES.into(), protocol::ICMPV6);
                    let checksum = ip.pseudo(body.len()).bytes(&body).checksum();
                    body[2..4].copy_from_slice(&checksum.to_be_bytes());
                    ip.hop_limit = 1;
                    world.inject(&packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), hardware(2), &ip.build(&body)));
                }
            }
            5 => {
                let by = input.word().unwrap_or(1);
                // Up to a minute, or up to three days.
                let by = if by & 0x8000 == 0 { Duration::from_millis(u64::from(by) * 2) } else { Duration::from_secs(u64::from(by & 0x7fff) * 8) };
                world.advance(by);
            }
            6 => {
                // Addresses come and go.
                let choice = input.byte().unwrap_or(0);
                let addr: IpAddr = if choice & 1 == 0 { Ipv4Addr::new(10, 0, 0, 16 + (choice >> 4)).into() } else { Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 16 + u16::from(choice >> 4)).into() };
                if choice & 2 == 0 {
                    let _ = world.interface.add_address(tcpip::Prefix::new(addr, if addr.is_ipv4() { 24 } else { 64 }).unwrap());
                } else {
                    let _ = world.interface.remove_address(addr);
                }
                let _ = world.interface.address_status(addr);
                world.collect();
            }
            7 => {
                // Groups are joined and left.
                let choice = input.byte().unwrap_or(0);
                let group: IpAddr = if choice & 1 == 0 { Ipv4Addr::new(239, 1, 2, choice >> 6).into() } else { Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, u16::from(choice >> 6)).into() };
                if choice & 2 == 0 {
                    let _ = world.interface.join_group(group);
                } else {
                    let _ = world.interface.leave_group(group);
                }
                world.collect();
            }
            8 => {
                let choice = input.byte().unwrap_or(0);
                if world.sockets.len() < 3 {
                    let local = if choice & 1 == 0 { Local::Any } else { Local::Port(5000 + u16::from(choice >> 6)) };
                    world.sockets.extend(world.stack.udp_bind(local, UdpOptions { send_buffer: 8000, ..UdpOptions::default() }).ok());
                } else {
                    drop(world.sockets.swap_remove(usize::from(choice) % world.sockets.len()));
                }
            }
            9 => {
                // A datagram to a neighbor, a group, everyone, or beyond the link.
                let (Some(a), Some(len)) = (input.byte(), input.word()) else { break };
                if world.sockets.is_empty() {
                    continue;
                }
                let dst: IpAddr = match a % 8 {
                    0 => v4(a >> 3).into(),
                    1 => v6(a >> 3).into(),
                    2 => Ipv4Addr::new(239, 1, 2, a >> 6).into(),
                    3 => Ipv4Addr::BROADCAST.into(),
                    4 => "2001:db8:ffff::1".parse().unwrap(),
                    5 => "203.0.113.9".parse().unwrap(),
                    6 => Ipv4Addr::new(10, 0, 0, a).into(),
                    _ => Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, u16::from(a)).into(),
                };
                let mut datagram = Datagram::to(SocketAddr::new(dst, 4000), Bytes::from(vec![0x3cu8; usize::from(len) % 3000]));
                datagram.src.set_port(5000);
                if a & 0x80 != 0 {
                    datagram.interface = Some(world.interface.id());
                }
                if a & 0x40 != 0 {
                    datagram.link = Some(hardware(a));
                }
                let socket = &world.sockets[usize::from(a >> 3) % world.sockets.len()];
                let _ = socket.try_send(&[datagram]);
                world.collect();
            }
            10 => {
                // A datagram arrives, and whoever takes it answers.
                let (Some(a), Some(len)) = (input.byte(), input.byte()) else { break };
                let data = vec![0xa5u8; usize::from(len)];
                let datagram = if a & 1 == 0 {
                    packet::udp(SocketAddr::new(v4(1 + (a >> 1 & 1)).into(), 4000), SocketAddr::new(v4(a >> 2).into(), 5000 + u16::from(a >> 6)), &data)
                } else {
                    let (src, dst) = (v6(1 + (a >> 1 & 1)), v6(a >> 2));
                    if src.is_unspecified() {
                        continue;
                    }
                    packet::udp(SocketAddr::new(src.into(), 4000), SocketAddr::new(dst.into(), 5000 + u16::from(a >> 6)), &data)
                };
                world.inject(&packet::in_frame(hardware(a >> 4), hardware(2 + (a >> 7)), &datagram));
                // What has arrived so far is answered once: an answer to the stack itself is
                // left for the next time.
                for socket in &world.sockets {
                    let mut arrived = Vec::new();
                    let _ = socket.try_recv_many(&mut arrived, 16);
                    for received in arrived {
                        let _ = socket.try_send(&[received.reply(received.payload.clone())]);
                    }
                }
                world.collect();
            }
            _ => {
                let choice = input.byte().unwrap_or(0);
                if choice & 1 == 0 {
                    let _ = world.interface.advertise(None);
                } else {
                    let advertised = RouterAdvertisements { prefixes: vec!["fd00:1::/64".parse().unwrap()], lifetime: Duration::from_secs(u64::from(choice) * 8), ..RouterAdvertisements::default() };
                    let _ = world.interface.advertise(Some(advertised));
                }
                let _ = (world.interface.addresses(), world.interface.groups(), world.interface.dns_servers());
                world.collect();
            }
        }
    }
    // Everything is closed and nobody answers any more: what waited for a neighbor is given
    // up, and with it the last byte of memory.
    world.sockets.clear();
    world.collect();
    world.advance(Duration::from_secs(60));
    assert_eq!(world.stack.memory_used(), 0, "memory is still counted");
    let _ = ethertype::ARP;
}

fuzz_target!(|input: &[u8]| run(input));
