//! Packets for tests: built field by field, and read back with every checksum checked.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use tcpip::Transmit;
use tcpip::wire::tcp::{self, Flags};
use tcpip::wire::ethernet::{self, Address};
use tcpip::wire::{arp, icmpv4, icmpv6, ipv4, ipv6, ndp, protocol, udp};
use xtun_wire::checksum::{Sum, pseudo_v4, pseudo_v6};
use xtun_wire::{Checksum, Gso};

/// The IP header of a packet to build. Every field can be set to what a test needs, valid or
/// not.
#[derive(Clone, Debug)]
pub struct Ip {
    /// Where the packet comes from.
    pub src: IpAddr,
    /// Where the packet goes.
    pub dst: IpAddr,
    /// What the payload is.
    pub protocol: u8,
    /// The type of service or traffic class.
    pub tos: u8,
    /// The time to live or hop limit.
    pub hop_limit: u8,
    /// The identification of an IPv4 packet.
    pub id: u16,
    /// The "don't fragment" flag of an IPv4 packet.
    pub dont_fragment: bool,
    /// The "more fragments" flag of an IPv4 packet.
    pub more_fragments: bool,
    /// The fragment offset of an IPv4 packet, in bytes.
    pub fragment_offset: usize,
    /// The options of an IPv4 packet, a multiple of four bytes.
    pub options: Vec<u8>,
    /// The flow label of an IPv6 packet.
    pub flow_label: u32,
    /// The extension headers of an IPv6 packet as they lie on the wire, and what the fixed
    /// header names as following it. The last of them has to name `protocol`.
    pub extensions: Option<(u8, Vec<u8>)>,
}

impl Ip {
    /// A header between two addresses of one family, with 64 hops to go and nothing else set.
    pub fn new(src: IpAddr, dst: IpAddr, protocol: u8) -> Ip {
        assert_eq!(src.is_ipv4(), dst.is_ipv4(), "a packet has addresses of one family");
        Ip { src, dst, protocol, tos: 0, hop_limit: 64, id: 0, dont_fragment: false, more_fragments: false, fragment_offset: 0, options: Vec::new(), flow_label: 0, extensions: None }
    }

    /// The sum of the pseudo header for a transport payload of `len` bytes.
    pub fn pseudo(&self, len: usize) -> Sum {
        match (self.src, self.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => pseudo_v4(&src.octets(), &dst.octets(), self.protocol, len as u16),
            (IpAddr::V6(src), IpAddr::V6(dst)) => pseudo_v6(&src.octets(), &dst.octets(), self.protocol, len as u32),
            _ => unreachable!(),
        }
    }

    /// The packet: this header in front of `payload`.
    pub fn build(&self, payload: &[u8]) -> Vec<u8> {
        match (self.src, self.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let header = ipv4::Header {
                    header_len: ipv4::HEADER_LEN + self.options.len(),
                    total_len: ipv4::HEADER_LEN + self.options.len() + payload.len(),
                    tos: self.tos,
                    id: self.id,
                    dont_fragment: self.dont_fragment,
                    more_fragments: self.more_fragments,
                    fragment_offset: self.fragment_offset,
                    ttl: self.hop_limit,
                    protocol: self.protocol,
                    src,
                    dst,
                    source_route: false,
                };
                let mut packet = vec![0u8; header.header_len];
                header.emit(&self.options, &mut packet);
                packet.extend_from_slice(payload);
                packet
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let (next_header, extensions) = match &self.extensions {
                    Some((first, bytes)) => (*first, &bytes[..]),
                    None => (self.protocol, &[][..]),
                };
                let mut header = ipv6::Header::new(src, dst, next_header, extensions.len() + payload.len());
                header.traffic_class = self.tos;
                header.hop_limit = self.hop_limit;
                header.flow_label = self.flow_label;
                let mut packet = vec![0u8; ipv6::HEADER_LEN];
                header.emit(&mut packet);
                packet.extend_from_slice(extensions);
                packet.extend_from_slice(payload);
                packet
            }
            _ => unreachable!(),
        }
    }
}

/// An ICMP message for IPv4 behind `ip`, with `data` behind its header.
pub fn icmpv4(ip: &Ip, message: icmpv4::Message, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; icmpv4::HEADER_LEN];
    message.emit(Sum::ZERO.bytes(data), &mut payload);
    payload.extend_from_slice(data);
    ip.build(&payload)
}

/// An ICMPv6 message behind `ip`, with `data` behind its header.
pub fn icmpv6(ip: &Ip, message: icmpv6::Message, data: &[u8]) -> Vec<u8> {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (ip.src, ip.dst) else { panic!("ICMPv6 travels in IPv6") };
    let mut payload = vec![0u8; icmpv6::HEADER_LEN];
    message.emit(src, dst, Sum::ZERO.bytes(data), data.len(), &mut payload);
    payload.extend_from_slice(data);
    ip.build(&payload)
}

/// An echo request from `src` to `dst`, ICMP or ICMPv6 by the family of the addresses.
pub fn echo_request(src: IpAddr, dst: IpAddr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    if src.is_ipv4() {
        icmpv4(&Ip::new(src, dst, protocol::ICMP), icmpv4::Message::EchoRequest { id, seq }, data)
    } else {
        icmpv6(&Ip::new(src, dst, protocol::ICMPV6), icmpv6::Message::EchoRequest { id, seq }, data)
    }
}

/// A UDP datagram behind `ip`.
pub fn udp_in(ip: &Ip, src_port: u16, dst_port: u16, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; udp::HEADER_LEN];
    udp::Header { src_port, dst_port, len: udp::HEADER_LEN + data.len(), checksum: 0 }.emit(&mut payload);
    payload.extend_from_slice(data);
    let checksum = ip.pseudo(payload.len()).bytes(&payload).checksum();
    payload[6..8].copy_from_slice(&checksum.to_be_bytes());
    ip.build(&payload)
}

/// A UDP datagram from `src` to `dst`.
pub fn udp(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    udp_in(&Ip::new(src.ip(), dst.ip(), protocol::UDP), src.port(), dst.port(), data)
}

/// The Ethernet frame from `src` to `dst` that carries `payload` of the type `ethertype`.
pub fn frame(dst: Address, src: Address, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; ethernet::HEADER_LEN];
    ethernet::Header { dst, src, ethertype }.emit(&mut frame);
    frame.extend_from_slice(payload);
    frame
}

/// The Ethernet frame from `src` to `dst` that carries the IP packet `packet`.
pub fn in_frame(dst: Address, src: Address, packet: &[u8]) -> Vec<u8> {
    let ethertype = if packet[0] >> 4 == 4 { ethernet::ethertype::IPV4 } else { ethernet::ethertype::IPV6 };
    frame(dst, src, ethertype, packet)
}

/// The Ethernet frame to `dst` that carries an ARP packet, from the hardware address the
/// packet names as its sender.
pub fn arp(dst: Address, packet: &arp::Packet) -> Vec<u8> {
    let mut payload = [0u8; arp::LEN];
    packet.emit(&mut payload);
    frame(dst, packet.sender_hardware, ethernet::ethertype::ARP, &payload)
}

/// The IPv6 packet from `src` to `dst` that carries a message of neighbor discovery, with
/// all its hops left as such a message has to arrive.
pub fn ndp(src: Ipv6Addr, dst: Ipv6Addr, message: &ndp::Message) -> Vec<u8> {
    let mut ip = Ip::new(src.into(), dst.into(), protocol::ICMPV6);
    ip.hop_limit = 255;
    let mut payload = Vec::new();
    message.emit(&mut payload);
    let checksum = ip.pseudo(payload.len()).bytes(&payload).checksum();
    payload[2..4].copy_from_slice(&checksum.to_be_bytes());
    ip.build(&payload)
}

/// Cuts an IP packet whose header has neither options nor extension headers into fragments
/// that carry `size` bytes of its payload each, the last one what is left. The fragments
/// carry the identification `id`.
///
/// # Panics
///
/// When `size` is no multiple of eight, or the packet has no IP header that can be read.
pub fn fragments(packet: &[u8], size: usize, id: u32) -> Vec<Vec<u8>> {
    assert!(size > 0 && size.is_multiple_of(8), "fragments carry whole units of eight bytes");
    let (src, dst, next, data): (IpAddr, IpAddr, u8, &[u8]) = if packet[0] >> 4 == 4 {
        let header = ipv4::Header::parse(packet, true).expect("a valid IPv4 header");
        (header.src.into(), header.dst.into(), header.protocol, &packet[header.header_len..])
    } else {
        let header = ipv6::Header::parse(packet).expect("a valid IPv6 header");
        (header.src.into(), header.dst.into(), header.next_header, &packet[ipv6::HEADER_LEN..])
    };
    let count = data.len().div_ceil(size);
    (0..count)
        .map(|index| {
            let (start, end) = (index * size, ((index + 1) * size).min(data.len()));
            let mut ip = Ip::new(src, dst, next);
            if src.is_ipv4() {
                ip.id = id as u16;
                ip.more_fragments = index + 1 < count;
                ip.fragment_offset = start;
            } else {
                let mut header = [0u8; ipv6::FRAGMENT_LEN];
                ipv6::Fragment { next_header: next, offset: start, more: index + 1 < count, id }.emit(&mut header);
                ip.extensions = Some((protocol::FRAGMENT, header.to_vec()));
            }
            ip.build(&data[start..end])
        })
        .collect()
}

/// What a packet carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// An ICMP message for IPv4 and what follows its header.
    Icmpv4(icmpv4::Message, Vec<u8>),
    /// An ICMPv6 message and what follows its header.
    Icmpv6(icmpv6::Message, Vec<u8>),
    /// A UDP datagram: its ports and its data.
    Udp(u16, u16, Vec<u8>),
    /// A TCP segment.
    Tcp(Segment),
    /// Anything else.
    Other,
}

/// A TCP segment read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// The port of the sender.
    pub src_port: u16,
    /// The port of the receiver.
    pub dst_port: u16,
    /// The sequence number.
    pub seq: u32,
    /// The acknowledgment number.
    pub ack: u32,
    /// The flags.
    pub flags: Flags,
    /// The window field.
    pub window: u16,
    /// The options.
    pub options: tcp::Options,
    /// The options as they lie in the header.
    pub raw_options: Vec<u8>,
    /// The data.
    pub data: Vec<u8>,
}

impl Segment {
    /// How much sequence space the segment takes.
    pub fn seq_len(&self) -> u32 {
        self.data.len() as u32 + u32::from(self.flags.contains(Flags::SYN)) + u32::from(self.flags.contains(Flags::FIN))
    }
}

/// A TCP segment to build.
#[derive(Clone, Debug)]
pub struct Tcp {
    /// The IP header in front of it.
    pub ip: Ip,
    /// The port of the sender.
    pub src_port: u16,
    /// The port of the receiver.
    pub dst_port: u16,
    /// The sequence number.
    pub seq: u32,
    /// The acknowledgment number.
    pub ack: u32,
    /// The flags.
    pub flags: Flags,
    /// The window field.
    pub window: u16,
    /// The options.
    pub options: tcp::Options,
    /// Bytes to use as the options in place of `options`, valid or not.
    pub raw_options: Option<Vec<u8>>,
    /// The data.
    pub data: Vec<u8>,
    /// The urgent pointer.
    pub urgent: u16,
    /// Added to the right checksum: zero for a segment that is to be taken.
    pub checksum_error: u16,
}

impl Tcp {
    /// A segment from `src` to `dst` without flags, options or data, with a window of 65,535.
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Tcp {
        Tcp {
            ip: Ip::new(src.ip(), dst.ip(), protocol::TCP),
            src_port: src.port(),
            dst_port: dst.port(),
            seq: 0,
            ack: 0,
            flags: Flags::NONE,
            window: 65_535,
            options: tcp::Options::default(),
            raw_options: None,
            data: Vec::new(),
            urgent: 0,
            checksum_error: 0,
        }
    }

    /// The packet.
    pub fn build(&self) -> Vec<u8> {
        let options = match &self.raw_options {
            Some(raw) => raw.clone(),
            None => {
                let mut bytes = vec![0u8; self.options.len()];
                self.options.emit(&mut bytes);
                bytes
            }
        };
        let header_len = tcp::HEADER_LEN + options.len();
        let mut segment = vec![0u8; header_len];
        let header = tcp::Header { src_port: self.src_port, dst_port: self.dst_port, seq: self.seq, ack: self.ack, flags: self.flags, window: self.window, checksum: 0, urgent: self.urgent, header_len };
        header.emit(&mut segment);
        segment[tcp::HEADER_LEN..].copy_from_slice(&options);
        segment.extend_from_slice(&self.data);
        let checksum = self.ip.pseudo(segment.len()).bytes(&segment).checksum().wrapping_add(self.checksum_error);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        self.ip.build(&segment)
    }
}

/// A packet read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// Where the packet comes from.
    pub src: IpAddr,
    /// Where the packet goes.
    pub dst: IpAddr,
    /// What the payload is.
    pub protocol: u8,
    /// The type of service or traffic class.
    pub tos: u8,
    /// The time to live or hop limit.
    pub hop_limit: u8,
    /// The identification of an IPv4 packet.
    pub id: u16,
    /// The "don't fragment" flag of an IPv4 packet.
    pub dont_fragment: bool,
    /// The flow label of an IPv6 packet.
    pub flow_label: u32,
    /// What follows the IP header.
    pub payload: Vec<u8>,
    /// The payload, read.
    pub transport: Transport,
}

/// Reads a packet that a stack sent. Whatever is wrong with it fails the test that reads it:
/// a wrong length, a wrong checksum, a header that cannot be.
pub fn parse(packet: &[u8]) -> Parsed {
    // A fragment carries a piece of a payload: what it is a piece of is not read here.
    let (mut parsed, v6, fragment) = match packet[0] >> 4 {
        4 => {
            let header = ipv4::Header::parse(packet, true).expect("a valid IPv4 header");
            assert_eq!(header.total_len, packet.len(), "the total length is that of the packet");
            let parsed = Parsed {
                src: IpAddr::V4(header.src),
                dst: IpAddr::V4(header.dst),
                protocol: header.protocol,
                tos: header.tos,
                hop_limit: header.ttl,
                id: header.id,
                dont_fragment: header.dont_fragment,
                flow_label: 0,
                payload: packet[header.header_len..].to_vec(),
                transport: Transport::Other,
            };
            (parsed, false, header.is_fragment())
        }
        6 => {
            let header = ipv6::Header::parse(packet).expect("a valid IPv6 header");
            assert_eq!(header.total_len(), packet.len(), "the payload length is that of the packet");
            let upper = ipv6::walk(packet, &header).expect("extension headers that can be walked");
            let parsed = Parsed {
                src: IpAddr::V6(header.src),
                dst: IpAddr::V6(header.dst),
                protocol: upper.protocol,
                tos: header.traffic_class,
                hop_limit: header.hop_limit,
                id: 0,
                dont_fragment: false,
                flow_label: header.flow_label,
                payload: packet[upper.offset..].to_vec(),
                transport: Transport::Other,
            };
            (parsed, true, upper.fragment.is_some())
        }
        version => panic!("a packet of IP version {version}"),
    };
    let payload = &parsed.payload;
    let pseudo = |len: usize| Ip::new(parsed.src, parsed.dst, parsed.protocol).pseudo(len);
    parsed.transport = match parsed.protocol {
        _ if fragment => Transport::Other,
        protocol::ICMP if !v6 => {
            let message = icmpv4::Message::parse(payload, true).expect("a valid ICMP message");
            Transport::Icmpv4(message, payload[icmpv4::HEADER_LEN..].to_vec())
        }
        protocol::ICMPV6 if v6 => {
            assert_eq!(pseudo(payload.len()).bytes(payload).fold(), 0xffff, "the ICMPv6 checksum is right");
            let message = icmpv6::Message::parse(payload).expect("a valid ICMPv6 message");
            Transport::Icmpv6(message, payload[icmpv6::HEADER_LEN..].to_vec())
        }
        protocol::UDP => {
            let header = udp::Header::parse(payload).expect("a valid UDP header");
            assert_eq!(header.len, payload.len(), "the UDP length is that of the payload");
            if v6 || header.checksum != 0 {
                assert_eq!(pseudo(payload.len()).bytes(payload).fold(), 0xffff, "the UDP checksum is right");
            }
            Transport::Udp(header.src_port, header.dst_port, payload[udp::HEADER_LEN..].to_vec())
        }
        protocol::TCP => {
            let header = tcp::Header::parse(payload).expect("a valid TCP header");
            assert_eq!(pseudo(payload.len()).bytes(payload).fold(), 0xffff, "the TCP checksum is right");
            assert_eq!(payload[12] & 0x0f, 0, "the reserved bits are zero");
            let options = &payload[tcp::HEADER_LEN..header.header_len];
            let read = tcp::Options::parse(options);
            let mut again = vec![0u8; read.len()];
            read.emit(&mut again);
            assert_eq!(options, again, "the options are written as this stack writes them");
            Transport::Tcp(Segment {
                src_port: header.src_port,
                dst_port: header.dst_port,
                seq: header.seq,
                ack: header.ack,
                flags: header.flags,
                window: header.window,
                options: read,
                raw_options: options.to_vec(),
                data: payload[header.header_len..].to_vec(),
            })
        }
        _ => Transport::Other,
    };
    parsed
}

/// Reads a packet that anything may have sent, the kernel of a system for one: the TCP
/// segment it carries and the addresses it travels between, if it carries one whole. The
/// checksum of the segment has to be right; how its sender writes options is its own affair.
pub fn segment_of(packet: &[u8]) -> Option<(IpAddr, IpAddr, Segment)> {
    let (src, dst, payload): (IpAddr, IpAddr, &[u8]) = match packet.first()? >> 4 {
        4 => {
            let header = ipv4::Header::parse(packet, true).ok()?;
            if header.protocol != protocol::TCP || header.is_fragment() || header.total_len > packet.len() {
                return None;
            }
            (header.src.into(), header.dst.into(), &packet[header.header_len..header.total_len])
        }
        6 => {
            let header = ipv6::Header::parse(packet).ok()?;
            let upper = ipv6::walk(packet, &header).ok()?;
            if upper.protocol != protocol::TCP || upper.fragment.is_some() || header.total_len() > packet.len() {
                return None;
            }
            (header.src.into(), header.dst.into(), &packet[upper.offset..header.total_len()])
        }
        _ => return None,
    };
    let header = tcp::Header::parse(payload).ok()?;
    assert_eq!(Ip::new(src, dst, protocol::TCP).pseudo(payload.len()).bytes(payload).fold(), 0xffff, "the TCP checksum is right");
    let options = &payload[tcp::HEADER_LEN..header.header_len];
    let segment = Segment {
        src_port: header.src_port,
        dst_port: header.dst_port,
        seq: header.seq,
        ack: header.ack,
        flags: header.flags,
        window: header.window,
        options: tcp::Options::parse(options),
        raw_options: options.to_vec(),
        data: payload[header.header_len..].to_vec(),
    };
    Some((src, dst, segment))
}

/// A packet as a stack handed it to its device.
#[derive(Clone, Debug)]
pub struct Sent {
    /// The bytes of the packet in one piece, with its checksum completed if the stack left
    /// that to the device.
    pub bytes: Vec<u8>,
    /// Whether the stack left the checksum to the device.
    pub partial: bool,
    /// Set when the packet is a segment for the device to cut.
    pub gso: Option<Gso>,
    /// In how many pieces the payload came.
    pub pieces: usize,
}

impl Sent {
    /// Puts the pieces of a packet together.
    pub fn of(transmit: &Transmit<'_>) -> Sent {
        let mut bytes = transmit.head.to_vec();
        for piece in transmit.body {
            bytes.extend_from_slice(piece);
        }
        let partial = match transmit.checksum {
            Checksum::Partial { start, offset } => {
                let (start, at) = (usize::from(start), usize::from(start) + usize::from(offset));
                let checksum = Sum::ZERO.bytes(&bytes[start..]).checksum();
                bytes[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
                true
            }
            _ => false,
        };
        Sent { bytes, partial, gso: transmit.gso, pieces: transmit.body.len() }
    }

    /// The packet, read.
    pub fn parse(&self) -> Parsed {
        parse(&self.bytes)
    }

    /// The Ethernet header of a frame, and what the frame carries.
    pub fn ethernet(&self) -> (ethernet::Header, &[u8]) {
        (ethernet::Header::parse(&self.bytes).expect("an Ethernet header"), &self.bytes[ethernet::HEADER_LEN..])
    }
}
