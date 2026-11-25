//! Every reader of `tcpip::wire` on arbitrary bytes: the first byte chooses the reader, the
//! rest is what it reads. What a reader accepts is written again and must read the same.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tcpip::wire::{arp, ethernet, icmpv4, icmpv6, igmp, ipv4, ipv6, mld, ndp, tcp, udp};

fuzz_target!(|input: &[u8]| {
    let Some((reader, data)) = input.split_first() else { return };
    match reader % 11 {
        0 => {
            if let Ok(header) = ethernet::Header::parse(data) {
                let mut out = [0u8; ethernet::HEADER_LEN];
                header.emit(&mut out);
                assert_eq!(out, data[..ethernet::HEADER_LEN]);
            }
        }
        1 => {
            if let Ok(packet) = arp::Packet::parse(data) {
                let mut out = [0u8; arp::LEN];
                packet.emit(&mut out);
                assert_eq!(out, data[..arp::LEN]);
            }
        }
        2 => {
            for verify in [false, true] {
                if let Ok(header) = ipv4::Header::parse(data, verify) {
                    assert!(ipv4::HEADER_LEN <= header.header_len && header.header_len <= header.total_len && header.total_len <= data.len());
                    assert_eq!(header.payload_len(), header.total_len - header.header_len);
                    if verify {
                        let mut out = vec![0u8; header.header_len];
                        header.emit(&data[ipv4::HEADER_LEN..header.header_len], &mut out);
                        // The reserved flag is the one bit a header does not carry over.
                        out[6] |= data[6] & 0x80;
                        assert_eq!(out[..10], data[..10]);
                        assert_eq!(out[12..], data[12..header.header_len]);
                    }
                }
            }
        }
        3 => {
            if let Ok(header) = ipv6::Header::parse(data) {
                let mut out = [0u8; ipv6::HEADER_LEN];
                header.emit(&mut out);
                assert_eq!(out, data[..ipv6::HEADER_LEN]);
                if let Ok(upper) = ipv6::walk(&data[..header.total_len()], &header) {
                    assert!(ipv6::HEADER_LEN <= upper.offset && upper.offset <= header.total_len());
                    if upper.fragment.is_some() {
                        assert!(upper.fragment_named_at < upper.offset);
                    }
                }
            }
        }
        4 => {
            if let Ok(header) = tcp::Header::parse(data) {
                assert!(tcp::HEADER_LEN <= header.header_len && header.header_len <= data.len());
                let options = tcp::Options::parse(&data[tcp::HEADER_LEN..header.header_len]);
                if options.len() <= tcp::MAX_OPTIONS_LEN {
                    let mut out = vec![0u8; options.len()];
                    options.emit(&mut out);
                    assert_eq!(tcp::Options::parse(&out), options);
                }
            }
        }
        5 => {
            if let Ok(header) = udp::Header::parse(data) {
                assert!(udp::HEADER_LEN <= header.len && header.len <= data.len());
                let mut out = [0u8; udp::HEADER_LEN];
                header.emit(&mut out);
                assert_eq!(out, data[..udp::HEADER_LEN]);
            }
        }
        6 => {
            for verify in [false, true] {
                let _ = icmpv4::Message::parse(data, verify);
            }
        }
        7 => {
            if let Ok(message) = icmpv6::Message::parse(data) {
                let _ = message.is_error();
            }
            let _ = icmpv6::verify("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap(), data);
        }
        8 => {
            if let Ok(Some(message)) = ndp::Message::parse(data) {
                let mut out = Vec::new();
                message.emit(&mut out);
                assert_eq!(ndp::Message::parse(&out), Ok(Some(message)));
            }
        }
        9 => {
            let _ = igmp::Message::parse(data);
            // The same bytes with a checksum that lets them through.
            if data.len() >= 8 {
                let mut checked = data.to_vec();
                checked[2] = 0;
                checked[3] = 0;
                let mut sum = 0u32;
                for pair in checked.chunks(2) {
                    sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
                }
                while sum >> 16 != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                checked[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                let _ = igmp::Message::parse(&checked);
            }
        }
        _ => {
            if let Ok(Some(message)) = mld::Message::parse(data) {
                if !matches!(message, mld::Message::Query { .. }) {
                    let mut out = Vec::new();
                    message.emit(&mut out);
                    assert_eq!(mld::Message::parse(&out), Ok(Some(message)));
                }
            }
        }
    }
});
