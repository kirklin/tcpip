//! Multicast groups: what an interface listens to, and what it tells the routers on its link.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tcpip::wire::{igmp, ipv4, mld, protocol};
use tcpip::{DropReason, Error, Instant, Local, UdpOptions};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Ip, udp};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

/// The IGMP messages the stack has sent since the script last looked: when, where to, and
/// what. Each is checked for what makes routers look at it and keeps it on the link.
fn igmp_sent(script: &mut Script) -> Vec<(u64, Ipv4Addr, igmp::Message)> {
    script.collect();
    let mut sent = Vec::new();
    while let Some((at, packet)) = script.next_sent() {
        let header = ipv4::Header::parse(&packet.bytes, true).unwrap();
        assert_eq!((header.protocol, header.ttl, header.tos, header.header_len), (protocol::IGMP, 1, 0xc0, 24));
        assert_eq!(packet.bytes[20..24], ipv4::ROUTER_ALERT);
        assert_eq!(IpAddr::V4(header.src), Script::local_v4());
        sent.push((at.as_millis(), header.dst, igmp::Message::parse(&packet.bytes[24..]).unwrap().unwrap()));
    }
    sent
}

/// The MLD messages the stack has sent since the script last looked: when, where from, where
/// to, and what.
fn mld_sent(script: &mut Script) -> Vec<(u64, Ipv6Addr, Ipv6Addr, mld::Message)> {
    script.collect();
    let mut sent = Vec::new();
    while let Some((at, packet)) = script.next_sent() {
        let parsed = packet.parse();
        assert_eq!((parsed.protocol, parsed.hop_limit), (protocol::ICMPV6, 1));
        assert_eq!(packet.bytes[6], protocol::HOP_BY_HOP, "behind the header that has routers look at it");
        assert_eq!(packet.bytes[40..48], mld::ROUTER_ALERT);
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (parsed.src, parsed.dst) else { panic!() };
        sent.push((at.as_millis(), src, dst, mld::Message::parse(&parsed.payload).unwrap().unwrap()));
    }
    sent
}

fn record(kind: u8, group: &str) -> igmp::Record {
    igmp::Record { kind, group: group.parse().unwrap(), sources: Vec::new() }
}

/// An IGMP message from a router on the link.
fn from_router(dst: &str, message: &igmp::Message) -> Vec<u8> {
    let mut body = Vec::new();
    message.emit(&mut body);
    let mut ip = Ip::new("10.0.0.254".parse().unwrap(), dst.parse().unwrap(), protocol::IGMP);
    ip.hop_limit = 1;
    ip.build(&body)
}

#[test]
fn an_interface_listens_to_the_groups_it_has_joined_and_tells_the_routers() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(5353), UdpOptions::default()).unwrap();
    let group: IpAddr = "239.1.2.3".parse().unwrap();
    let to_group = udp(addr("10.0.0.2:5353"), addr("239.1.2.3:5353"), b"to the group");
    script.inject(&to_group);
    assert_eq!((drops(&script, DropReason::NotLocal), socket.try_recv()), (1, Err(Error::WouldBlock)));
    script.interface.join_group(group).unwrap();
    assert_eq!(script.interface.join_group(group), Err(Error::AddressInUse));
    assert_eq!(script.interface.join_group("10.0.0.9".parse().unwrap()), Err(Error::InvalidInput));
    assert_eq!(script.interface.groups(), [group]);
    // That it listens now is said twice: at once, and within a second.
    script.collect();
    script.sleep(Duration::from_secs(2));
    let sent = igmp_sent(&mut script);
    let joined = igmp::Message::Report3 { records: vec![record(igmp::CHANGE_TO_EXCLUDE, "239.1.2.3")] };
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(at, dst, message)| *at <= 1000 && *dst == igmp::ALL_V3_ROUTERS && *message == joined), "{sent:?}");
    assert_eq!(sent[0].0, 0);
    script.inject(&to_group);
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"to the group");
    // That it has stopped, likewise.
    script.interface.leave_group(group).unwrap();
    assert_eq!(script.interface.leave_group(group), Err(Error::AddressNotAvailable));
    script.sleep(Duration::from_secs(2));
    let sent = igmp_sent(&mut script);
    let left = igmp::Message::Report3 { records: vec![record(igmp::CHANGE_TO_INCLUDE, "239.1.2.3")] };
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(_, dst, message)| *dst == igmp::ALL_V3_ROUTERS && *message == left));
    script.inject(&to_group);
    assert_eq!(drops(&script, DropReason::NotLocal), 2);
    assert_eq!(script.stack.next_timer(), None);
    // The group every host listens to is nobody's news.
    script.interface.join_group(igmp::ALL_HOSTS.into()).unwrap();
    script.sleep(Duration::from_secs(2));
    assert!(igmp_sent(&mut script).is_empty());
}

#[test]
fn a_query_is_answered_with_the_groups_the_interface_listens_to() {
    let mut script = Script::new();
    for group in ["239.1.2.3", "239.4.5.6"] {
        script.interface.join_group(group.parse().unwrap()).unwrap();
    }
    script.sleep(Duration::from_secs(2));
    igmp_sent(&mut script);
    let asked = script.now().as_millis();
    // A router asks about all groups: one report with both, within the time it allows.
    let query = igmp::Message::Query { version: igmp::Version::V3, max_response: Duration::from_secs(5), group: Ipv4Addr::UNSPECIFIED };
    script.inject(&from_router("224.0.0.1", &query));
    script.inject(&from_router("224.0.0.1", &query));
    script.sleep(Duration::from_secs(6));
    let sent = igmp_sent(&mut script);
    assert_eq!(sent.len(), 1, "a second query does not bring a second answer");
    assert!(sent[0].0 - asked <= 5000 && sent[0].1 == igmp::ALL_V3_ROUTERS);
    assert_eq!(sent[0].2, igmp::Message::Report3 { records: vec![record(igmp::MODE_IS_EXCLUDE, "239.1.2.3"), record(igmp::MODE_IS_EXCLUDE, "239.4.5.6")] });
    // It asks about one group, and about one nobody here listens to.
    let about = |group: &str| igmp::Message::Query { version: igmp::Version::V3, max_response: Duration::from_secs(1), group: group.parse().unwrap() };
    script.inject(&from_router("239.4.5.6", &about("239.4.5.6")));
    script.inject(&from_router("224.0.0.1", &about("239.9.9.9")));
    script.sleep(Duration::from_secs(2));
    let sent = igmp_sent(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2, igmp::Message::Report3 { records: vec![record(igmp::MODE_IS_EXCLUDE, "239.4.5.6")] });
    // A query with a wrong checksum.
    let mut wrong = from_router("224.0.0.1", &query);
    *wrong.last_mut().unwrap() ^= 1;
    script.inject(&wrong);
    assert_eq!(drops(&script, DropReason::TransportChecksum), 1);
    script.sleep(Duration::from_secs(6));
    assert!(igmp_sent(&mut script).is_empty());
}

#[test]
fn queries_that_ask_for_answers_later_and_at_once_leave_no_timers_behind() {
    let mut script = Script::new();
    script.interface.join_group("239.1.2.3".parse().unwrap()).unwrap();
    script.sleep(Duration::from_secs(2));
    igmp_sent(&mut script);
    let query = |within: Duration| from_router("224.0.0.1", &igmp::Message::Query { version: igmp::Version::V3, max_response: within, group: Ipv4Addr::UNSPECIFIED });
    for _ in 0..100 {
        script.inject(&query(Duration::from_millis(12_700)));
        script.inject(&query(Duration::ZERO));
        script.sleep(Duration::from_millis(1));
    }
    assert_eq!(igmp_sent(&mut script).len(), 100, "each pair is answered once, at once");
    assert_eq!(script.stack.next_timer(), None, "nothing waits for the answers that came sooner");
}

#[test]
fn a_query_that_has_left_its_link_is_not_believed() {
    let mut script = Script::new();
    script.interface.join_group("239.1.2.3".parse().unwrap()).unwrap();
    script.sleep(Duration::from_secs(2));
    igmp_sent(&mut script);
    // A query of the first version that a router has passed on: one hop more than a query
    // has. The interface goes on speaking the current version.
    let query = igmp::Message::Query { version: igmp::Version::V1, max_response: Duration::from_secs(10), group: Ipv4Addr::UNSPECIFIED };
    let mut passed_on = from_router("224.0.0.1", &query);
    passed_on[8] = 2;
    passed_on[10..12].copy_from_slice(&[0, 0]);
    let checksum = xtun_wire::checksum::Sum::ZERO.bytes(&passed_on[..20]).checksum();
    passed_on[10..12].copy_from_slice(&checksum.to_be_bytes());
    script.inject(&passed_on);
    assert_eq!(drops(&script, DropReason::IcmpIgnored), 1);
    script.sleep(Duration::from_secs(11));
    assert!(igmp_sent(&mut script).is_empty());
    script.interface.join_group("239.4.5.6".parse().unwrap()).unwrap();
    let sent = igmp_sent(&mut script);
    assert_eq!(sent[0].2, igmp::Message::Report3 { records: vec![record(igmp::CHANGE_TO_EXCLUDE, "239.4.5.6")] });
}

#[test]
fn a_router_of_the_older_version_is_answered_in_its_version() {
    let mut script = Script::new();
    for group in ["239.1.2.3", "239.4.5.6"] {
        script.interface.join_group(group.parse().unwrap()).unwrap();
    }
    script.sleep(Duration::from_secs(2));
    igmp_sent(&mut script);
    let query = igmp::Message::Query { version: igmp::Version::V2, max_response: Duration::from_secs(10), group: Ipv4Addr::UNSPECIFIED };
    script.inject(&from_router("224.0.0.1", &query));
    // Another host reports one of the groups first: that group needs no second report.
    let other = igmp::Message::Report { version: igmp::Version::V2, group: "239.4.5.6".parse().unwrap() };
    let mut body = Vec::new();
    other.emit(&mut body);
    let mut ip = Ip::new("10.0.0.7".parse().unwrap(), "239.4.5.6".parse().unwrap(), protocol::IGMP);
    ip.hop_limit = 1;
    script.inject(&ip.build(&body));
    script.sleep(Duration::from_secs(11));
    let sent = igmp_sent(&mut script);
    assert_eq!(sent.len(), 1);
    // The report goes to the group itself, where the other listeners hear it.
    assert_eq!((sent[0].1, &sent[0].2), ("239.1.2.3".parse().unwrap(), &igmp::Message::Report { version: igmp::Version::V2, group: "239.1.2.3".parse().unwrap() }));
    // While that router is about, joining and leaving are said its way: a report to the
    // group, twice; a leave to the routers, once.
    script.interface.join_group("239.7.7.7".parse().unwrap()).unwrap();
    script.sleep(Duration::from_secs(11));
    let sent = igmp_sent(&mut script);
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|(_, dst, message)| *dst == Ipv4Addr::new(239, 7, 7, 7) && matches!(message, igmp::Message::Report { version: igmp::Version::V2, .. })));
    script.interface.leave_group("239.7.7.7".parse().unwrap()).unwrap();
    let sent = igmp_sent(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].1, &sent[0].2), (igmp::ALL_ROUTERS, &igmp::Message::Leave { group: "239.7.7.7".parse().unwrap() }));
    // Four minutes and twenty seconds after its last query the router counts as gone.
    script.run_until(Instant::from_secs(2 + 261));
    script.interface.join_group("239.8.8.8".parse().unwrap()).unwrap();
    let sent = igmp_sent(&mut script);
    assert_eq!((sent[0].1, &sent[0].2), (igmp::ALL_V3_ROUTERS, &igmp::Message::Report3 { records: vec![record(igmp::CHANGE_TO_EXCLUDE, "239.8.8.8")] }));
}

#[test]
fn groups_over_ipv6_are_reported_by_mld() {
    let mut script = Script::new();
    let group: Ipv6Addr = "ff05::1:3".parse().unwrap();
    let socket = script.stack.udp_bind(Local::Port(547), UdpOptions::default()).unwrap();
    script.interface.join_group(group.into()).unwrap();
    script.sleep(Duration::from_secs(2));
    let sent = mld_sent(&mut script);
    let joined = mld::Message::Report2 { records: vec![mld::Record { kind: mld::CHANGE_TO_EXCLUDE, group, sources: Vec::new() }] };
    assert_eq!(sent.len(), 2);
    // An interface without an address on the link reports from no address.
    assert!(sent.iter().all(|(_, src, dst, message)| src.is_unspecified() && *dst == mld::ALL_V2_ROUTERS && *message == joined), "{sent:?}");
    script.inject(&udp(addr("[fd00::2]:546"), SocketAddr::new(group.into(), 547), b"to the group"));
    assert_eq!(&socket.try_recv().unwrap().payload[..], b"to the group");
    // A router asks, from its address on the link, behind the header that had the stack's
    // own reports looked at.
    let query = |version2: bool, group: Ipv6Addr| {
        let mut body = Vec::new();
        mld::Message::Query { version2, max_response: Duration::from_secs(2), group }.emit(&mut body);
        let mut ip = Ip::new("fe80::1".parse().unwrap(), "ff02::1".parse().unwrap(), protocol::ICMPV6);
        ip.hop_limit = 1;
        let checksum = ip.pseudo(body.len()).bytes(&body).checksum();
        body[2..4].copy_from_slice(&checksum.to_be_bytes());
        ip.extensions = Some((protocol::HOP_BY_HOP, mld::ROUTER_ALERT.to_vec()));
        ip.build(&body)
    };
    script.inject(&query(true, Ipv6Addr::UNSPECIFIED));
    script.sleep(Duration::from_secs(3));
    let sent = mld_sent(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].3, mld::Message::Report2 { records: vec![mld::Record { kind: mld::MODE_IS_EXCLUDE, group, sources: Vec::new() }] });
    // A query that does not come from the link is not believed.
    let mut far = query(true, Ipv6Addr::UNSPECIFIED);
    far[8..24].copy_from_slice(&"fd00::2".parse::<Ipv6Addr>().unwrap().octets());
    let checksum_at = 48 + 2;
    far[checksum_at..checksum_at + 2].copy_from_slice(&[0, 0]);
    let checksum = Ip::new("fd00::2".parse().unwrap(), "ff02::1".parse().unwrap(), protocol::ICMPV6).pseudo(far.len() - 48).bytes(&far[48..]).checksum();
    far[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
    script.inject(&far);
    assert_eq!(drops(&script, DropReason::IcmpIgnored), 1);
    // A router of the first version: reports to the group, and a word to the routers when
    // the interface leaves.
    script.inject(&query(false, Ipv6Addr::UNSPECIFIED));
    script.sleep(Duration::from_secs(3));
    let sent = mld_sent(&mut script);
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].2, &sent[0].3), (group, &mld::Message::Report { group }));
    script.interface.leave_group(group.into()).unwrap();
    let sent = mld_sent(&mut script);
    assert_eq!((sent.len(), sent[0].2, &sent[0].3), (1, mld::ALL_ROUTERS, &mld::Message::Done { group }));
    // Groups that do not reach beyond the host, and the group of all hosts, are not
    // reported.
    script.run_until(Instant::from_secs(300));
    script.interface.join_group("ff01::5".parse().unwrap()).unwrap();
    script.interface.join_group("ff02::1".parse().unwrap()).unwrap();
    script.sleep(Duration::from_secs(2));
    assert!(mld_sent(&mut script).is_empty());
    let _ = packet::parse;
}
