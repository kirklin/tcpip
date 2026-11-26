//! ICMP as the IP layer needs it: echo requests are answered (RFC 792, RFC 4443).

use std::net::IpAddr;
use std::sync::atomic::Ordering;

use smallvec::SmallVec;
use xtun_wire::Checksum;
use xtun_wire::checksum::Sum;

use super::{Context, Egress, Local, Packet, route, send};
use crate::stats::DropReason;
use crate::wire::{icmpv4, icmpv6};

/// Whether the checksum of an ICMP message is to be taken as right, and whether it is.
fn checksum_ok(packet: &Packet<'_>, sum: impl FnOnce() -> bool) -> bool {
    !packet.unverified() || sum()
}

/// The answer to an echo request: the same data back to where it came from.
fn echo_reply(context: &mut Context<'_>, packet: &Packet<'_>, id: u16, seq: u16) {
    let data = &packet.payload()[8..];
    let src = match packet.local {
        Local::Unicast => Some(packet.dst),
        _ => None,
    };
    let mut egress = Egress::new(packet.src, packet.protocol);
    egress.port = packet.port;
    egress.mtu = context.inner.path_mtus.get(packet.src, context.now).unwrap_or(0);
    egress.body = packet.keep(context.inner, data);
    let config = context.config.clone();
    // An answer to a link-local address leaves through the interface the request came in on.
    let via = match packet.src {
        IpAddr::V6(v6) if crate::address::is_link_local_v6(v6) && !packet.iface.is_loopback() => Some(packet.iface.id),
        _ => None,
    };
    let Ok(path) = route(&config, packet.src, src, via) else {
        return context.dropped(DropReason::NoRoute);
    };
    let mut header = [0u8; 8];
    match (path.src, packet.src) {
        (IpAddr::V4(_), IpAddr::V4(_)) => icmpv4::Message::EchoReply { id, seq }.emit(Sum::ZERO.bytes(data), &mut header),
        (IpAddr::V6(src), IpAddr::V6(dst)) => icmpv6::Message::EchoReply { id, seq }.emit(src, dst, Sum::ZERO.bytes(data), data.len(), &mut header),
        _ => return,
    }
    egress.header = SmallVec::from_slice(&header);
    egress.checksum = Checksum::Valid;
    context.inner.stats.icmp.echoes_answered.fetch_add(1, Ordering::Relaxed);
    if send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// Takes an ICMP message that arrived in an IPv4 packet for the stack.
pub(crate) fn input_v4(context: &mut Context<'_>, packet: &Packet<'_>) {
    let message = match icmpv4::Message::parse(packet.payload(), packet.unverified()) {
        Ok(message) => message,
        Err(crate::wire::Error::Checksum) => return context.dropped(DropReason::TransportChecksum),
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    context.inner.stats.icmp.received.fetch_add(1, Ordering::Relaxed);
    match message {
        icmpv4::Message::EchoRequest { id, seq } if packet.local == Local::Unicast => echo_reply(context, packet, id, seq),
        // An echo request that went to many is left unanswered, as hosts commonly do.
        icmpv4::Message::EchoRequest { .. } | icmpv4::Message::EchoReply { .. } => context.dropped(DropReason::NoSocket),
        _ => context.dropped(DropReason::IcmpIgnored),
    }
}

/// Takes an ICMPv6 message that arrived for the stack.
pub(crate) fn input_v6(context: &mut Context<'_>, packet: &Packet<'_>) {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (packet.src, packet.dst) else { return };
    let payload = packet.payload();
    let message = match icmpv6::Message::parse(payload) {
        Ok(message) => message,
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    if !checksum_ok(packet, || icmpv6::verify(src, dst, payload)) {
        return context.dropped(DropReason::TransportChecksum);
    }
    context.inner.stats.icmp.received.fetch_add(1, Ordering::Relaxed);
    match message {
        icmpv6::Message::EchoRequest { id, seq } if packet.local != Local::Any => echo_reply(context, packet, id, seq),
        icmpv6::Message::EchoRequest { .. } | icmpv6::Message::EchoReply { .. } => context.dropped(DropReason::NoSocket),
        _ => context.dropped(DropReason::IcmpIgnored),
    }
}
