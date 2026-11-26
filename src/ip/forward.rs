//! Packets for other hosts are passed on (RFC 1812, section 5; RFC 8200).

use std::net::IpAddr;

use bytes::Bytes;
use smallvec::SmallVec;
use xtun_wire::checksum::Sum;
use xtun_wire::{Checksum, Gso, GsoKind};

use super::icmp::{self, Problem};
use super::{Arrival, Context, Local, Origin, Packet, Path, enqueue, route};
use crate::address::is_link_local_v6;
use crate::link::neighbor::Sender;
use crate::port::Queued;
use crate::stack::Iface;
use crate::stats::DropReason;
use crate::wire::{ipv4, ipv6};

/// Where the transport header of the packet in `data` starts and what protocol it is;
/// `None` for a packet whose headers cannot be walked.
fn layout(data: &[u8]) -> Option<(usize, u8)> {
    match data.first()? >> 4 {
        4 => {
            let header = ipv4::Header::parse(data, false).ok()?;
            Some((header.header_len, header.protocol))
        }
        6 => {
            let header = ipv6::Header::parse(data).ok()?;
            let upper = ipv6::walk(data, &header).ok()?;
            Some((upper.offset, upper.protocol))
        }
        _ => None,
    }
}

/// Whether the device of `iface` takes a segment of this kind whole.
fn takes(iface: &Iface, gso: Gso) -> bool {
    match gso.kind {
        GsoKind::Udp => iface.offload.udp_segments,
        _ => iface.offload.tcp_segments,
    }
}

/// The options of an IPv4 header that every fragment repeats: those whose type says so (RFC
/// 791, section 3.1), filled up to whole words.
fn copied_options(options: &[u8]) -> SmallVec<[u8; 64]> {
    let mut copied = SmallVec::new();
    let mut rest = options;
    while let Some(&kind) = rest.first() {
        match kind {
            0 => break,
            1 => rest = &rest[1..],
            _ => {
                let len = usize::from(rest.get(1).copied().unwrap_or(0));
                if len < 2 || len > rest.len() {
                    break;
                }
                if kind & 0x80 != 0 {
                    copied.extend_from_slice(&rest[..len]);
                }
                rest = &rest[len..];
            }
        }
    }
    while copied.len() % 4 != 0 {
        copied.push(0);
    }
    copied
}

/// The bytes of `part` to keep while the packet waits for its device.
fn keep(context: &Context<'_>, origin: Origin<'_>, part: &[u8]) -> SmallVec<[Bytes; 2]> {
    match origin {
        Origin::Handed { bytes, .. } => SmallVec::from_iter([bytes.slice_ref(part)]),
        Origin::Lent => context.inner.pool.copy(part).into_iter().map(|chunk| chunk.bytes).collect(),
    }
}

/// Takes one hop off the packet whose IP header is at the start of `header`; it has more
/// than one left.
fn take_hop(header: &mut [u8]) {
    if header[0] >> 4 == 6 {
        header[7] -= 1;
    } else {
        ipv4::decrement_ttl(header);
    }
}

/// Hands a packet for another host, which fits the way out, to its next hop, with the hop it
/// makes taken off.
#[allow(clippy::too_many_arguments)]
fn pass(context: &mut Context<'_>, path: &Path, port: usize, sender: Sender, data: &[u8], origin: Origin<'_>, checksum: Checksum, gso: Option<Gso>) {
    let out = &path.interface;
    let link = out.link_len();
    let v6 = data[0] >> 4 == 6;
    let header = if v6 { ipv6::HEADER_LEN } else { usize::from(data[0] & 0x0f) * 4 };
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, link);
    head.extend_from_slice(&data[..header]);
    take_hop(&mut head[link..]);
    let (body, checksum) = match checksum {
        Checksum::Partial { start, offset } if out.offload.checksum => (keep(context, origin, &data[header..]), Checksum::Partial { start: start + link as u16, offset }),
        // The device does not finish checksums: the stack does, over the packet in one
        // piece.
        Checksum::Partial { start, offset } => {
            head.extend_from_slice(&data[header..]);
            let (from, at) = (link + usize::from(start), link + usize::from(start) + usize::from(offset));
            let sum = Sum::ZERO.bytes(&head[from..]).checksum();
            head[at..at + 2].copy_from_slice(&sum.to_be_bytes());
            (SmallVec::new(), Checksum::Valid)
        }
        _ => (keep(context, origin, &data[header..]), Checksum::Valid),
    };
    let gso = gso.map(|gso| Gso { header_len: gso.header_len + link as u16, ..gso });
    context.inner.stats.ip.forwarded.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    enqueue(context, path, port, false, sender, None, Queued { head, body, checksum, gso, charge: 0, owner: None });
}

/// Passes an IPv4 packet on in fragments of `mtu` bytes at most (RFC 791, section 3.2).
fn pass_in_fragments(context: &mut Context<'_>, path: &Path, port: usize, sender: Sender, data: &[u8], mtu: usize) {
    let Ok(original) = ipv4::Header::parse(data, false) else { return context.dropped(DropReason::IpHeader) };
    let options = &data[ipv4::HEADER_LEN..original.header_len];
    let payload = &data[original.header_len..];
    let room = mtu.saturating_sub(original.header_len) & !7;
    if room == 0 {
        return context.dropped(DropReason::TooBig);
    }
    let later = copied_options(options);
    let mut at = 0;
    while at < payload.len() {
        let len = room.min(payload.len() - at);
        let options: &[u8] = if at == 0 { options } else { &later };
        let mut header = original;
        header.header_len = ipv4::HEADER_LEN + options.len();
        header.total_len = header.header_len + len;
        header.fragment_offset = original.fragment_offset + at;
        header.more_fragments = original.more_fragments || at + len < payload.len();
        let mut fragment = vec![0u8; header.header_len];
        header.emit(options, &mut fragment);
        fragment.extend_from_slice(&payload[at..at + len]);
        pass(context, path, port, sender, &fragment, Origin::Lent, Checksum::Valid, None);
        at += len;
    }
}

/// Takes a packet that arrived for another host: an interface that forwards passes it on by
/// the routes of the stack.
pub(super) fn forward(context: &mut Context<'_>, arrival: Arrival<'_>, data: &[u8]) {
    let iface = arrival.iface;
    if !iface.forwarding {
        return context.dropped(DropReason::NotLocal);
    }
    let Some((offset, protocol)) = layout(data) else { return context.dropped(DropReason::ExtensionHeader) };
    let v6 = data[0] >> 4 == 6;
    let (src, dst, tos, hops): (IpAddr, IpAddr, u8, u8) = if v6 {
        let header = ipv6::Header::parse(data).expect("the header was read before");
        (header.src.into(), header.dst.into(), header.traffic_class, header.hop_limit)
    } else {
        let header = ipv4::Header::parse(data, false).expect("the header was read before");
        (header.src.into(), header.dst.into(), header.tos, header.ttl)
    };
    // What is meant for one link stays on it, and so does what could not be answered.
    let stays = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => dst.is_broadcast() || dst.is_multicast() || dst.is_link_local() || dst.is_loopback() || src.is_link_local() || src.is_unspecified(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => dst.is_multicast() || dst.is_loopback() || is_link_local_v6(dst) || is_link_local_v6(src) || src.is_unspecified(),
        _ => true,
    };
    if stays {
        return context.dropped(DropReason::NotLocal);
    }
    let packet = Packet {
        iface,
        port: arrival.port,
        src,
        dst,
        protocol,
        tos,
        hop_limit: hops,
        data,
        offset,
        origin: arrival.origin,
        checksum: arrival.checksum,
        gso: arrival.gso,
        local: Local::Unicast,
        link_src: arrival.link_src,
    };
    if hops <= 1 {
        context.dropped(DropReason::HopLimit);
        return icmp::error(context, &packet, Problem::Hops);
    }
    let config = context.config.clone();
    let Ok(path) = route(&config, dst, Some(src), None) else {
        context.dropped(DropReason::NoRoute);
        return icmp::error(context, &packet, Problem::Network);
    };
    let sender = Sender::Other { told: icmp::answers(&packet, Problem::Host) };
    let mtu = path.mtu();
    match arrival.gso {
        None if data.len() > mtu => {
            // An IPv4 packet that may be cut is cut; the sender of any other is told what
            // the way out takes.
            if !v6 && data[6] & 0x40 == 0 && !matches!(arrival.checksum, Checksum::Partial { .. }) {
                return pass_in_fragments(context, &path, arrival.port, sender, data, mtu);
            }
            context.dropped(DropReason::TooBig);
            icmp::error(context, &packet, Problem::TooBig(mtu as u32))
        }
        Some(gso) if usize::from(gso.header_len) + usize::from(gso.segment_size) > mtu => {
            context.dropped(DropReason::TooBig);
            icmp::error(context, &packet, Problem::TooBig(mtu as u32))
        }
        // A segment for a device that does not take segments is cut into its packets.
        Some(gso) if !takes(&path.interface, gso) => {
            let mut copy = data.to_vec();
            let Ok(mut frame) = xtun_wire::Frame::new(&mut copy, arrival.checksum, Some(gso)) else { return context.dropped(DropReason::TransportHeader) };
            let mut segments = frame.segments();
            while let Some(segment) = segments.next() {
                pass(context, &path, arrival.port, sender, segment.data(), Origin::Lent, segment.checksum(), None);
            }
        }
        gso => pass(context, &path, arrival.port, sender, data, arrival.origin, arrival.checksum, gso),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_options_marked_for_it_are_repeated_in_fragments() {
        // A record route (not repeated), padding, and a security option (repeated).
        let options = [7, 7, 4, 0, 0, 0, 0, 1, 130, 4, 0xab, 0xcd];
        assert_eq!(&copied_options(&options)[..], [130, 4, 0xab, 0xcd]);
        // One of three bytes is filled up to a word; an option that is cut short ends the
        // walk.
        assert_eq!(&copied_options(&[0x94, 3, 0, 1])[..], [0x94, 3, 0, 0]);
        assert_eq!(&copied_options(&[1, 1, 0x94, 9, 0])[..], [] as [u8; 0]);
        assert!(copied_options(&[]).is_empty());
    }
}
