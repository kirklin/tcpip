//! The IP layer: packets come in, are checked and sorted by where they go; packets go out
//! with the header and the route they need.

pub(crate) mod icmp;
pub mod route;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::Waker;

use bytes::Bytes;
use smallvec::SmallVec;
use xtun_wire::checksum::Sum;
use xtun_wire::{Checksum, Gso};

use crate::address::{scope_v4, scope_v6, valid_source_v4, valid_source_v6};
use crate::error::{Error, Result};
use crate::port::{Data, Owner, Queued, Received};
use crate::stack::{Config, Iface, Inner};
use crate::stats::DropReason;
use crate::tcp::demux::Batch;
use crate::tcp::shard::ShardGuard;
use crate::time::Instant;
use crate::wire::{self, ipv4, ipv6, protocol};

/// How many packets that the stack itself answers with may wait in the output queue of a
/// port.
const QUEUE_LIMIT: usize = 4096;

/// One call into the stack: the configuration it works with from beginning to end, the moment
/// it happens at, and what it leaves to be done once every lock is released.
pub(crate) struct Context<'s> {
    pub inner: &'s Inner,
    pub config: Arc<Config>,
    pub now: Instant,
    /// Packets from the stack to itself, which enter again before the call returns.
    looped: VecDeque<Looped>,
    /// Who is to be woken.
    pub wakers: Vec<Waker>,
}

/// A packet from the stack to itself.
struct Looped {
    bytes: Bytes,
    memory: usize,
    checksum: Checksum,
    gso: Option<Gso>,
}

impl<'s> Context<'s> {
    /// The context of a call at the moment `now`.
    pub fn new(inner: &'s Inner, now: Instant) -> Context<'s> {
        Context { inner, config: inner.config(), now: inner.see(now), looped: VecDeque::new(), wakers: Vec::new() }
    }

    /// Locks a shard for this call. Time does not go back for a shard: a call that comes to
    /// it after another, which may have read the clock later, goes on from the latest moment
    /// that any call has named. A connection is therefore never worked on at a moment before
    /// one it was worked on already, and the timestamps it sends never fall.
    pub fn shard(&mut self, index: usize) -> ShardGuard<'s> {
        let shard = self.inner.shards[index].lock();
        self.now = self.inner.see(self.now);
        shard
    }

    /// Counts a packet dropped for `reason`.
    pub fn dropped(&self, reason: DropReason) {
        self.inner.stats.drop(reason);
    }

    /// Ends the call: packets to the stack itself come in, then everyone who waits for
    /// something the call brought is woken.
    pub fn finish(mut self) {
        while let Some(packet) = self.looped.pop_front() {
            let loopback = self.config.loopback().clone();
            let origin = Origin::Handed { bytes: &packet.bytes, memory: packet.memory };
            let arrival = Arrival { iface: &loopback, port: 0, origin, checksum: packet.checksum, gso: packet.gso };
            let mut batch = Batch::new();
            input_packet(&mut self, arrival, &packet.bytes, &mut batch);
            batch.run(&mut self);
        }
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }
}

/// Where the bytes of an incoming packet live.
#[derive(Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// In memory that is lent for the call.
    Lent,
    /// In memory that was handed over: `memory` bytes stay allocated for as long as a slice of
    /// `bytes` lives.
    Handed { bytes: &'a Bytes, memory: usize },
}

/// Why a packet counts as local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Local {
    /// It goes to an address of the stack.
    Unicast,
    /// It goes to a broadcast address.
    Broadcast,
    /// It goes to a group the stack listens to.
    Multicast,
    /// It arrived on an interface that takes packets to every address.
    Any,
}

/// A packet on its way in, with its IP header read and checked.
#[derive(Clone, Copy)]
pub(crate) struct Packet<'a> {
    pub iface: &'a Arc<Iface>,
    pub port: usize,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub tos: u8,
    /// The whole packet, from its IP header on.
    pub data: &'a [u8],
    /// Where the transport header starts.
    pub offset: usize,
    pub origin: Origin<'a>,
    /// How far the transport checksum is done; a partial one counts from the start of `data`.
    pub checksum: Checksum,
    pub gso: Option<Gso>,
    pub local: Local,
}

impl<'a> Packet<'a> {
    /// What follows the IP header and its extensions.
    pub fn payload(&self) -> &'a [u8] {
        &self.data[self.offset..]
    }

    /// Whether the transport checksum still has to be checked.
    pub fn unverified(&self) -> bool {
        self.checksum == Checksum::Unverified
    }

    /// The sum of the pseudo header for a transport payload of `len` bytes.
    pub fn pseudo(&self, len: usize) -> Sum {
        pseudo(self.src, self.dst, self.protocol, len)
    }

    /// The bytes of `part`, a part of `data`, to keep: a slice of the memory that was handed
    /// over, or a copy.
    pub fn keep(&self, inner: &Inner, part: &'a [u8]) -> SmallVec<[Bytes; 2]> {
        match self.origin {
            Origin::Handed { bytes, .. } => SmallVec::from_iter([bytes.slice_ref(part)]),
            Origin::Lent => inner.pool.copy(part).into_iter().map(|chunk| chunk.bytes).collect(),
        }
    }
}

/// The sum of the pseudo header of a transport payload of `len` bytes between two addresses of
/// one family.
pub(crate) fn pseudo(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> Sum {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => xtun_wire::checksum::pseudo_v4(&src.octets(), &dst.octets(), protocol, len as u16),
        (IpAddr::V6(src), IpAddr::V6(dst)) => xtun_wire::checksum::pseudo_v6(&src.octets(), &dst.octets(), protocol, len as u32),
        _ => unreachable!("a packet has addresses of one family"),
    }
}

/// Takes a frame from a device.
pub(crate) fn input_frame<'f>(context: &mut Context<'_>, iface: &'f Arc<Iface>, port: usize, frame: &'f Received<'_>, batch: &mut Batch<'f>) {
    let (data, origin) = match &frame.data {
        Data::Borrowed(data) => (*data, Origin::Lent),
        Data::Owned { bytes, memory } => (&bytes[..], Origin::Handed { bytes, memory: *memory }),
    };
    iface.state.counters.received(data.len());
    context.inner.stats.total.received(data.len());
    let arrival = Arrival { iface, port, origin, checksum: frame.checksum, gso: frame.gso };
    input_packet(context, arrival, data, batch);
}

/// How a packet arrived.
#[derive(Clone, Copy)]
struct Arrival<'f> {
    iface: &'f Arc<Iface>,
    port: usize,
    origin: Origin<'f>,
    checksum: Checksum,
    gso: Option<Gso>,
}

/// Takes an IP packet. What it holds for TCP goes into `batch`.
fn input_packet<'f>(context: &mut Context<'_>, arrival: Arrival<'f>, data: &'f [u8], batch: &mut Batch<'f>) {
    match data.first().map(|byte| byte >> 4) {
        Some(4) => input_v4(context, arrival, data, batch),
        Some(6) => input_v6(context, arrival, data, batch),
        _ => context.dropped(DropReason::IpHeader),
    }
}

fn header_error(error: wire::Error) -> DropReason {
    match error {
        wire::Error::Checksum => DropReason::IpChecksum,
        wire::Error::Truncated | wire::Error::Malformed => DropReason::IpHeader,
    }
}

fn input_v4<'f>(context: &mut Context<'_>, arrival: Arrival<'f>, data: &'f [u8], batch: &mut Batch<'f>) {
    let Arrival { iface, port, origin, checksum, gso } = arrival;
    // Packets of the stack to itself were never on a wire.
    let header = match ipv4::Header::parse(data, !iface.is_loopback()) {
        Ok(header) => header,
        Err(error) => return context.dropped(header_error(error)),
    };
    if !valid_source_v4(header.src, iface.is_loopback()) || context.config.is_broadcast(header.src) {
        return context.dropped(DropReason::IpSource);
    }
    if header.source_route {
        return context.dropped(DropReason::SourceRoute);
    }
    context.inner.stats.ip.received.fetch_add(1, Ordering::Relaxed);
    let Some(local) = classify(&context.config, iface, IpAddr::V4(header.dst)) else {
        return context.dropped(DropReason::NotLocal);
    };
    let packet = Packet {
        iface,
        port,
        src: IpAddr::V4(header.src),
        dst: IpAddr::V4(header.dst),
        protocol: header.protocol,
        tos: header.tos,
        data: &data[..header.total_len],
        offset: header.header_len,
        origin,
        checksum,
        gso,
        local,
    };
    // The stack does not put fragments together.
    if header.is_fragment() {
        return context.dropped(DropReason::Reassembly);
    }
    deliver(context, &packet, batch);
}

fn input_v6<'f>(context: &mut Context<'_>, arrival: Arrival<'f>, data: &'f [u8], batch: &mut Batch<'f>) {
    let Arrival { iface, port, origin, checksum, gso } = arrival;
    let header = match ipv6::Header::parse(data) {
        Ok(header) => header,
        Err(error) => return context.dropped(header_error(error)),
    };
    if !valid_source_v6(header.src, iface.is_loopback()) {
        return context.dropped(DropReason::IpSource);
    }
    let data = &data[..header.total_len()];
    context.inner.stats.ip.received.fetch_add(1, Ordering::Relaxed);
    let Some(local) = classify(&context.config, iface, IpAddr::V6(header.dst)) else {
        return context.dropped(DropReason::NotLocal);
    };
    let mut packet = Packet {
        iface,
        port,
        src: IpAddr::V6(header.src),
        dst: IpAddr::V6(header.dst),
        protocol: header.next_header,
        tos: header.traffic_class,
        data,
        offset: ipv6::HEADER_LEN,
        origin,
        checksum,
        gso,
        local,
    };
    let upper = match ipv6::walk(data, &header) {
        Ok(upper) => upper,
        Err(ipv6::Refused::Dropped) => return context.dropped(DropReason::ExtensionHeader),
        Err(ipv6::Refused::Problem { code, pointer, even_multicast }) => {
            context.dropped(DropReason::ExtensionHeader);
            if even_multicast || !header.dst.is_multicast() {
                icmp::error(context, &packet, icmp::Problem::Parameter { code, pointer });
            }
            return;
        }
    };
    packet.protocol = upper.protocol;
    packet.offset = upper.offset;
    // The stack does not put fragments together.
    if upper.fragment.is_some() {
        return context.dropped(DropReason::Reassembly);
    }
    deliver(context, &packet, batch);
}

/// Whether a packet to `dst` that arrived on `iface` is for the stack, and why.
fn classify(config: &Config, iface: &Iface, dst: IpAddr) -> Option<Local> {
    if config.local_interface(dst).is_some() {
        return Some(Local::Unicast);
    }
    match dst {
        IpAddr::V4(v4) if config.is_broadcast(v4) => return Some(Local::Broadcast),
        IpAddr::V4(v4) if v4 == wire::igmp::ALL_HOSTS => return Some(Local::Multicast),
        IpAddr::V6(v6) if v6 == wire::mld::ALL_NODES => return Some(Local::Multicast),
        _ => {}
    }
    if iface.any_address && !dst.is_multicast() { Some(Local::Any) } else { None }
}

/// Hands a packet for the stack to what takes its protocol.
fn deliver<'f>(context: &mut Context<'_>, packet: &Packet<'f>, batch: &mut Batch<'f>) {
    context.inner.stats.ip.delivered.fetch_add(1, Ordering::Relaxed);
    match (packet.protocol, packet.dst) {
        (protocol::TCP, _) => batch.push(context, packet),
        (protocol::ICMP, IpAddr::V4(_)) => icmp::input_v4(context, packet),
        (protocol::ICMPV6, IpAddr::V6(_)) => icmp::input_v6(context, packet),
        (protocol::NO_NEXT, IpAddr::V6(_)) => {}
        _ => {
            context.dropped(DropReason::Protocol);
            icmp::error(context, packet, icmp::Problem::Protocol);
        }
    }
}

/// Where a packet goes.
#[derive(Clone, Debug)]
pub(crate) struct Path {
    /// The interface it leaves through; the loopback interface when it goes to the stack
    /// itself.
    pub interface: Arc<Iface>,
    /// Whom it is handed to on the link: the destination or a router.
    pub next_hop: IpAddr,
    /// The address it comes from.
    pub src: IpAddr,
}

impl Path {
    /// The way out through `interface` to `next_hop` on its link, from `src`.
    pub fn on(interface: Arc<Iface>, next_hop: IpAddr, src: IpAddr) -> Path {
        Path { interface, next_hop, src }
    }

    /// The largest packet the interface carries along this path.
    pub fn mtu(&self) -> usize {
        self.interface.mtu
    }

    /// How many hops a packet on this path may travel when its sender names no number.
    pub fn hop_limit(&self) -> u8 {
        64
    }
}

/// How many leading bits two addresses of one family share.
fn common_bits(a: IpAddr, b: IpAddr) -> u32 {
    (crate::address::bits(a) ^ crate::address::bits(b)).leading_zeros()
}

fn scope(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(addr) => scope_v4(addr),
        IpAddr::V6(addr) => scope_v6(addr),
    }
}

/// The address of `iface`, or failing that of any interface, that packets to `dst` come from
/// (RFC 6724, section 5): the destination itself if it is one of them, then one of the
/// smallest scope that reaches the destination, then the one that shares the most leading
/// bits with the destination.
pub(crate) fn select_source(config: &Config, iface: &Iface, dst: IpAddr) -> Option<IpAddr> {
    let wanted = scope(dst);
    let rank = |addr: IpAddr| {
        let own = scope(addr);
        // Scopes that reach the destination come first, the smallest of them first of all;
        // then those that fall short, the largest first.
        let reach = if own >= wanted { (1, u8::MAX - own) } else { (0, own) };
        (addr == dst, reach, common_bits(addr, dst))
    };
    let of = |iface: &Iface| iface.addresses.iter().map(|prefix| prefix.addr()).filter(|addr| addr.is_ipv4() == dst.is_ipv4()).map(|addr| (rank(addr), addr)).max_by_key(|(rank, _)| *rank);
    let best = of(iface).or_else(|| config.interfaces.iter().flatten().filter(|other| !other.is_loopback()).filter_map(|other| of(other)).max_by_key(|(rank, _)| *rank));
    best.map(|(_, addr)| addr)
}

/// Finds the way to `dst`: from `src` when the sender has an address already, out through the
/// interface `via` when the sender insists on one.
pub(crate) fn route(config: &Config, dst: IpAddr, src: Option<IpAddr>, via: Option<u32>) -> Result<Path> {
    if config.local_interface(dst).is_some() {
        return Ok(Path::on(config.loopback().clone(), dst, src.unwrap_or(dst)));
    }
    let (interface, next_hop) = match via {
        Some(id) => (config.interface(id).ok_or(Error::NetworkUnreachable)?, dst),
        None => {
            let hop = config.routes.lookup(dst).ok_or(Error::NetworkUnreachable)?;
            (config.interface(hop.interface).ok_or(Error::NetworkUnreachable)?, hop.gateway.unwrap_or(dst))
        }
    };
    let src = match src {
        Some(src) => src,
        None => select_source(config, interface, dst).ok_or(Error::AddressNotAvailable)?,
    };
    Ok(Path::on(interface.clone(), next_hop, src))
}

/// A transport payload to send.
pub(crate) struct Egress {
    pub dst: IpAddr,
    pub protocol: u8,
    pub tos: u8,
    /// How many hops the packet may travel; where the sender names no number, as many as
    /// packets on its path are given.
    pub hop_limit: Option<u8>,
    /// Whether routers on the way may cut an IPv4 packet into fragments.
    pub dont_fragment: bool,
    /// The largest packet the path is known to take, if that is less than the interface
    /// takes; zero if nothing is known.
    pub mtu: usize,
    /// The label of the flow, for IPv6.
    pub flow_label: u32,
    /// The transport header, and for small messages what follows it.
    pub header: SmallVec<[u8; 64]>,
    /// The payload behind the header.
    pub body: SmallVec<[Bytes; 2]>,
    /// How far the transport checksum is done; a partial one counts from the start of
    /// `header`.
    pub checksum: Checksum,
    /// Set for a segment that the device is to cut; its header length is filled in here.
    pub gso: Option<Gso>,
    /// The port of the interface the packet leaves through.
    pub port: usize,
    /// Whether the memory of `body` is counted by whoever sends it. The body of a packet that
    /// nobody counts is counted while it waits in the output queue.
    pub counted: bool,
    /// The connection the packet belongs to, if it counts what it has waiting in the output
    /// queues.
    pub owner: Option<Owner>,
}

impl Egress {
    /// A payload of `protocol` for `dst` with nothing in it yet, to leave through the first
    /// port of its interface.
    pub fn new(dst: IpAddr, protocol: u8) -> Egress {
        Egress {
            dst,
            protocol,
            tos: 0,
            hop_limit: None,
            dont_fragment: false,
            mtu: 0,
            flow_label: 0,
            header: SmallVec::new(),
            body: SmallVec::new(),
            checksum: Checksum::Valid,
            gso: None,
            port: 0,
            counted: false,
            owner: None,
        }
    }

    fn body_len(&self) -> usize {
        self.body.iter().map(Bytes::len).sum()
    }
}

/// Writes the IP header of a payload of `payload_len` bytes on `path` into `out`.
fn emit_header(inner: &Inner, path: &Path, egress: &Egress, payload_len: usize, out: &mut [u8]) {
    match (path.src, egress.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut header = ipv4::Header::new(src, dst, egress.protocol, payload_len);
            header.tos = egress.tos;
            header.ttl = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
            header.dont_fragment = egress.dont_fragment;
            // A packet that is never fragmented needs no identification (RFC 6864).
            header.id = if egress.dont_fragment { 0 } else { inner.fragment_id(path.src, egress.dst) as u16 };
            header.emit(&[], out);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut header = ipv6::Header::new(src, dst, egress.protocol, payload_len);
            header.traffic_class = egress.tos;
            header.hop_limit = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
            header.flow_label = egress.flow_label;
            header.emit(out);
        }
        _ => unreachable!("a path has addresses of one family"),
    }
}

fn header_len(dst: IpAddr) -> usize {
    if dst.is_ipv4() { ipv4::HEADER_LEN } else { ipv6::HEADER_LEN }
}

/// Finishes a partial checksum of a packet in pieces: `start` and `offset` count from the
/// start of `head`.
fn complete_checksum(head: &mut [u8], body: &[Bytes], start: usize, offset: usize) {
    let mut sum = Sum::ZERO.bytes(&head[start..]);
    for piece in body {
        sum = sum.bytes(piece);
    }
    let at = start + offset;
    head[at..at + 2].copy_from_slice(&sum.checksum().to_be_bytes());
}

/// Sends a transport payload on its way along `path`.
pub(crate) fn send(context: &mut Context<'_>, path: &Path, mut egress: Egress) -> Result<()> {
    context.inner.stats.ip.sent.fetch_add(1, Ordering::Relaxed);
    let iface = &path.interface;
    let ip_len = header_len(egress.dst);
    let (transport_len, body_len) = (egress.header.len(), egress.body_len());
    let total = ip_len + transport_len + body_len;
    if total > 65_535 {
        return Err(Error::MessageTooLong);
    }
    if iface.is_loopback() {
        // The packet in one piece, in memory of exactly its size: whoever keeps its payload
        // is counted for what it holds and no more.
        let mut packet = Vec::with_capacity(total);
        packet.resize(ip_len, 0);
        emit_header(context.inner, path, &egress, transport_len + body_len, &mut packet);
        packet.extend_from_slice(&egress.header);
        for piece in &egress.body {
            packet.extend_from_slice(piece);
        }
        let (bytes, memory) = (Bytes::from(packet), total);
        let checksum = match egress.checksum {
            Checksum::Partial { start, offset } => Checksum::Partial { start: start + ip_len as u16, offset },
            other => other,
        };
        let gso = egress.gso.map(|gso| Gso { header_len: (ip_len + transport_len) as u16, ..gso });
        context.looped.push_back(Looped { bytes, memory, checksum, gso });
        return Ok(());
    }
    let limit = if egress.mtu == 0 { path.mtu() } else { egress.mtu.min(path.mtu()) };
    if egress.gso.is_none() && total > limit {
        context.dropped(DropReason::TooBig);
        return Err(Error::MessageTooLong);
    }
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, ip_len);
    emit_header(context.inner, path, &egress, transport_len + body_len, &mut head);
    head.extend_from_slice(&egress.header);
    let transport = ip_len;
    let checksum = match egress.checksum {
        Checksum::Partial { start, offset } if iface.offload.checksum => Checksum::Partial { start: start + transport as u16, offset },
        Checksum::Partial { start, offset } => {
            complete_checksum(&mut head, &egress.body, transport + usize::from(start), usize::from(offset));
            Checksum::Valid
        }
        other => other,
    };
    let gso = egress.gso.map(|gso| Gso { header_len: (transport + transport_len) as u16, ..gso });
    let packet = Queued { head, body: std::mem::take(&mut egress.body), checksum, gso, charge: 0, owner: egress.owner.take() };
    push(context, iface, egress.port, egress.counted, packet);
    Ok(())
}

/// Puts a packet into the output queue of a port of `iface`. `counted` says whether whoever
/// sends the packet counts the memory of its body.
pub(crate) fn push(context: &mut Context<'_>, iface: &Iface, port: usize, counted: bool, mut packet: Queued) {
    let port = &iface.state.ports[port % iface.state.ports.len()];
    // What nobody holds back at its source is held back here.
    if !counted && packet.owner.is_none() && port.len() >= QUEUE_LIMIT {
        return context.dropped(DropReason::QueueFull);
    }
    let len = packet.len();
    packet.charge = if counted { packet.head.len() } else { len } as u32;
    context.inner.memory.charge(u64::from(packet.charge));
    if let Some(owner) = &packet.owner {
        owner.queued(len as u64);
    }
    if let Some(waker) = port.push(packet) {
        context.wakers.push(waker);
    }
}
