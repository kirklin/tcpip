//! Router advertisements: an interface that sends them, and one that takes them.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use tcpip::wire::ethernet::{Address, ethertype};
use tcpip::wire::{ndp, protocol};
use tcpip::{AddressStatus, Datagram, Instant, Interface, Local, RouterAdvertisements, Stack, UdpOptions};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Transport};

const OWN: Address = Address([2, 0, 0, 0, 0, 1]);
const ROUTER: Address = Address([2, 0, 0, 0, 0, 0xfe]);

fn v6(text: &str) -> Ipv6Addr {
    text.parse().unwrap()
}

/// The messages of neighbor discovery the stack has sent since the script last looked, MLD
/// reports and ARP left out: when, where from, where to, and what.
fn discovery(script: &mut Script) -> Vec<(u64, Ipv6Addr, Ipv6Addr, ndp::Message)> {
    script.collect();
    let mut sent = Vec::new();
    while let Some((at, frame)) = script.next_sent() {
        let (header, payload) = frame.ethernet();
        if header.ethertype != ethertype::IPV6 {
            continue;
        }
        let parsed = packet::parse(payload);
        if parsed.protocol != protocol::ICMPV6 || parsed.hop_limit != 255 {
            continue;
        }
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (parsed.src, parsed.dst) else { panic!() };
        if let Some(message) = ndp::Message::parse(&parsed.payload).unwrap() {
            sent.push((at.as_millis(), src, dst, message));
        }
    }
    sent
}

fn link_local(script: &Script) -> Ipv6Addr {
    script.interface.addresses().iter().find_map(|prefix| match prefix.addr() {
        IpAddr::V6(addr) if addr.segments()[0] == 0xfe80 => Some(addr),
        _ => None,
    }).expect("an address on the link")
}

#[test]
fn an_interface_that_advertises_tells_the_hosts_on_its_link() {
    let advertised = RouterAdvertisements { prefixes: vec!["fd00::/64".parse().unwrap()], mtu: Some(1400), dns: vec![v6("fd00::53")], ..RouterAdvertisements::default() };
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false).router_advertisements(advertised.clone()));
    script.run_until(Instant::from_secs(3600));
    let sent: Vec<_> = discovery(&mut script).into_iter().filter(|(.., message)| matches!(message, ndp::Message::RouterAdvert { .. })).collect();
    let own = link_local(&script);
    let expected = ndp::Message::RouterAdvert {
        hop_limit: 64,
        managed: false,
        other: false,
        lifetime: 1800,
        reachable_time: 0,
        retransmit_time: 0,
        options: ndp::Options {
            source_link: Some(OWN),
            target_link: None,
            mtu: Some(1400),
            prefixes: [ndp::PrefixInformation { prefix: v6("fd00::"), prefix_len: 64, on_link: true, autonomous: true, valid_lifetime: 2_592_000, preferred_lifetime: 604_800 }].into_iter().collect(),
            dns: [ndp::DnsServers { lifetime: 1800, servers: [v6("fd00::53")].into_iter().collect() }].into_iter().collect(),
        },
    };
    assert!(sent.iter().all(|(_, src, dst, message)| *src == own && *dst == v6("ff02::1") && *message == expected), "{sent:?}");
    // The first three come soon after one another, the others every few minutes.
    let times: Vec<u64> = sent.iter().map(|(at, ..)| *at).collect();
    assert!(times[0] <= 500 && times[1] - times[0] <= 16_000 && times[2] - times[1] <= 16_000, "{times:?}");
    assert!(times[3..].windows(2).all(|pair| (200_000..=600_000).contains(&(pair[1] - pair[0]))), "{times:?}");
    assert!((6..=18).contains(&(times.len() - 3)), "{times:?}");
    // A host asks: it is answered within half a second, and all hosts with it; a second
    // question right after is answered three seconds after that at the earliest.
    let host = v6("fe80::7");
    let solicit = ndp::Message::RouterSolicit { options: ndp::Options { source_link: Some(Address([2, 0, 0, 0, 0, 7])), ..ndp::Options::default() } };
    let asking = packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 2]), Address([2, 0, 0, 0, 0, 7]), &packet::ndp(host, v6("ff02::2"), &solicit));
    script.sleep(Duration::from_secs(10));
    discovery(&mut script);
    let asked = script.now().as_millis();
    script.inject(&asking);
    script.sleep(Duration::from_secs(1));
    let answer = discovery(&mut script);
    assert_eq!(answer.len(), 1);
    assert!(answer[0].0 - asked <= 500 && answer[0].2 == v6("ff02::1") && answer[0].3 == expected);
    script.inject(&asking);
    script.sleep(Duration::from_secs(4));
    let again = discovery(&mut script);
    assert_eq!(again.len(), 1);
    assert!((3000..=3500).contains(&(again[0].0 - answer[0].0)), "{} after the last one", again[0].0 - answer[0].0);
    // The interface stops being a router: it says so, with a lifetime of nothing.
    script.interface.advertise(None).unwrap();
    let last = discovery(&mut script);
    assert_eq!(last.len(), 1);
    assert!(matches!(last[0].3, ndp::Message::RouterAdvert { lifetime: 0, .. }));
    script.sleep(Duration::from_secs(3600));
    assert!(discovery(&mut script).is_empty());
    // An interface that is no Ethernet has no hosts to tell.
    assert!(Script::new().interface.advertise(Some(advertised)).is_err());
}

/// A stack that takes router advertisements, with its address on the link in use.
fn host(seed: u8) -> Script {
    let mut script = Script::with_stack(Stack::builder().seed([seed; 32]), Interface::ethernet(OWN).conflict_detection(false).accept_router_advertisements(true));
    // Its way out is for the routers on the link to tell.
    script.stack.remove_route("::/0".parse().unwrap()).unwrap();
    script.collect();
    script
}

/// The advertisement of the router at `fe80::fe` for the prefix `2001:db8:1::/64`.
fn advert(lifetime: u16, valid: u32, preferred: u32, more: impl FnOnce(&mut ndp::Options)) -> Vec<u8> {
    let prefix = ndp::PrefixInformation { prefix: v6("2001:db8:1::"), prefix_len: 64, on_link: true, autonomous: true, valid_lifetime: valid, preferred_lifetime: preferred };
    let mut options = ndp::Options { source_link: Some(ROUTER), prefixes: [prefix].into_iter().collect(), ..ndp::Options::default() };
    more(&mut options);
    let message = ndp::Message::RouterAdvert { hop_limit: 33, managed: false, other: false, lifetime, reachable_time: 0, retransmit_time: 0, options };
    packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), ROUTER, &packet::ndp(v6("fe80::fe"), v6("ff02::1"), &message))
}

/// The addresses the interface has made in the advertised prefix.
fn made(script: &Script) -> Vec<Ipv6Addr> {
    script.interface.addresses().iter().filter_map(|prefix| match prefix.addr() {
        IpAddr::V6(addr) if addr.segments()[..4] == [0x2001, 0xdb8, 1, 0] => Some(addr),
        _ => None,
    }).collect()
}

#[test]
fn a_host_asks_for_routers_until_one_answers() {
    let mut script = host(1);
    script.run_until(Instant::from_secs(30));
    let asked: Vec<_> = discovery(&mut script).into_iter().filter(|(.., message)| matches!(message, ndp::Message::RouterSolicit { .. })).collect();
    assert_eq!(asked.len(), 3);
    let own = link_local(&script);
    let options = ndp::Options { source_link: Some(OWN), ..ndp::Options::default() };
    assert!(asked.iter().all(|(_, src, dst, message)| *src == own && *dst == v6("ff02::2") && *message == ndp::Message::RouterSolicit { options: options.clone() }));
    assert!(asked[0].0 <= 1000 && asked[1].0 - asked[0].0 == 4000 && asked[2].0 - asked[1].0 == 4000);
    // One that is answered asks no more.
    let mut script = host(1);
    script.sleep(Duration::from_secs(2));
    script.inject(&advert(1800, 3600, 1800, |_| {}));
    script.run_until(Instant::from_secs(30));
    let asked = discovery(&mut script).into_iter().filter(|(.., message)| matches!(message, ndp::Message::RouterSolicit { .. })).count();
    assert_eq!(asked, 1);
    // An interface that was not told to takes nothing from routers.
    let mut deaf = Script::with(Interface::ethernet(OWN).conflict_detection(false));
    deaf.inject(&advert(1800, 3600, 1800, |_| {}));
    deaf.sleep(Duration::from_secs(5));
    assert!(made(&deaf).is_empty() && deaf.stack.route("2001:db8:9::1".parse().unwrap()).unwrap().1 == "2001:db8:9::1".parse::<IpAddr>().unwrap());
}

#[test]
fn a_host_makes_its_addresses_and_finds_its_way_out_from_an_advertisement() {
    let mut script = host(2);
    script.inject(&advert(1800, 86_400, 3600, |options| {
        options.mtu = Some(1400);
        options.dns = [ndp::DnsServers { lifetime: 600, servers: [v6("2001:db8:1::53")].into_iter().collect() }].into_iter().collect();
    }));
    // Two addresses in the prefix: one that stays the same, and one that changes.
    let addresses = made(&script);
    assert_eq!(addresses.len(), 2);
    let eui64 = v6("2001:db8:1:0:0:ff:fe00:1");
    assert!(!addresses.contains(&eui64), "neither gives the hardware address away");
    // A stack with the same seed and the same hardware address makes the same addresses;
    // one with another seed makes others.
    let mut again = host(2);
    again.inject(&advert(1800, 86_400, 3600, |_| {}));
    let mut other = host(3);
    other.inject(&advert(1800, 86_400, 3600, |_| {}));
    assert_eq!(made(&again), addresses);
    assert!(made(&other).iter().all(|addr| !addresses.contains(addr)));
    // The way out is the router; what is in the prefix is on the link.
    let stack = script.stack.clone();
    let route = move |dst: &str| stack.route(dst.parse().unwrap()).unwrap();
    assert_eq!(route("2001:db8:ffff::1").1, IpAddr::V6(v6("fe80::fe")));
    assert_eq!(route("2001:db8:1::99").1, IpAddr::V6(v6("2001:db8:1::99")));
    // Connections the stack opens come from one of the two: the one that changes.
    let IpAddr::V6(temporary) = route("2001:db8:ffff::1").2 else { panic!() };
    assert!(addresses.contains(&temporary));
    assert_eq!(script.interface.dns_servers(), [v6("2001:db8:1::53")]);
    // What it sends has the hop limit and keeps to the MTU that the router advertised; the
    // hardware address of the router is known from its advertisement.
    while script.next_sent().is_some() {}
    let socket = script.stack.udp_bind(Local::Port(5000), UdpOptions::default()).unwrap();
    socket.try_send(&[Datagram::to("[2001:db8:ffff::1]:9".parse().unwrap(), Bytes::from(vec![0u8; 1392]))]).unwrap();
    script.collect();
    let mut sizes = Vec::new();
    while let Some((_, frame)) = script.next_sent() {
        let (header, payload) = frame.ethernet();
        let parsed = packet::parse(payload);
        assert_eq!((header.dst, parsed.hop_limit, parsed.src), (ROUTER, 33, IpAddr::V6(temporary)));
        sizes.push(payload.len());
    }
    assert_eq!(sizes, [1400, 96], "1440 bytes in fragments of what the link takes");
    // IPv4 keeps the MTU of the interface and its own hop limit.
    socket.try_send(&[Datagram { link: Some(ROUTER), ..Datagram::to("10.0.0.2:9".parse().unwrap(), Bytes::from(vec![0u8; 1472])) }]).unwrap();
    script.collect();
    let (_, frame) = script.next_sent().unwrap();
    assert_eq!((frame.ethernet().1.len(), packet::parse(frame.ethernet().1).hop_limit), (1500, 64));
    // The DNS server is forgotten when its time is up, the router when its own is.
    script.sleep(Duration::from_secs(601));
    assert!(script.interface.dns_servers().is_empty());
    assert_eq!(route("2001:db8:ffff::1").1, IpAddr::V6(v6("fe80::fe")));
    script.sleep(Duration::from_secs(1200));
    assert!(script.stack.route("2001:db8:ffff::1".parse().unwrap()).is_err(), "no way out without a router");
    assert_eq!(made(&script).len(), 2, "the addresses stay for as long as the prefix said");
}

#[test]
fn each_option_of_dns_servers_says_how_long_its_own_last() {
    let mut script = host(7);
    script.inject(&advert(1800, 86_400, 3600, |options| {
        options.dns = [
            ndp::DnsServers { lifetime: 600, servers: [v6("2001:db8:1::53")].into_iter().collect() },
            ndp::DnsServers { lifetime: 60, servers: [v6("2001:db8:1::54")].into_iter().collect() },
        ]
        .into_iter()
        .collect();
    }));
    assert_eq!(script.interface.dns_servers(), [v6("2001:db8:1::53"), v6("2001:db8:1::54")]);
    script.sleep(Duration::from_secs(61));
    assert_eq!(script.interface.dns_servers(), [v6("2001:db8:1::53")]);
    script.sleep(Duration::from_secs(540));
    assert!(script.interface.dns_servers().is_empty());
}

#[test]
fn the_addresses_a_host_made_last_as_long_as_the_prefix_says() {
    let mut script = host(4);
    script.inject(&advert(1800, 7200 + 600, 600, |_| {}));
    let addresses = made(&script);
    assert_eq!(addresses.len(), 2);
    let source = |script: &Script| script.stack.route("2001:db8:1::99".parse().unwrap()).unwrap().2;
    let first = source(&script);
    assert!(addresses.iter().any(|addr| IpAddr::V6(*addr) == first));
    // After ten minutes neither is used for what the stack opens: that comes from the
    // address the interface was given by hand.
    script.sleep(Duration::from_secs(601));
    assert_eq!(made(&script).len(), 2);
    assert_eq!(source(&script), Script::local_v6());
    // An advertisement gives them more time.
    script.inject(&advert(1800, 7200 + 600, 600, |_| {}));
    assert_eq!(source(&script), first);
    // One that says the prefix ends in a minute is not believed that far: two hours stay.
    script.inject(&advert(1800, 60, 60, |_| {}));
    script.sleep(Duration::from_secs(7199));
    assert_eq!(made(&script).len(), 2);
    script.sleep(Duration::from_secs(2));
    assert!(made(&script).is_empty());
    // With the addresses the prefix is no longer on the link once its own time is up.
    assert!(script.stack.route("2001:db8:1::99".parse().unwrap()).is_err());
    assert_eq!(script.stack.next_timer(), None);
}

#[test]
fn a_host_learns_no_more_from_advertisements_than_a_link_has() {
    let mut script = host(6);
    let network = |index: u16| Ipv6Addr::new(0x2001, 0xdb8, 0x100 + index, 0, 0, 0, 0, 0);
    // Advertisements from many routers, each with many prefixes and DNS servers.
    for router in 0..20u16 {
        let prefixes = (0..10).map(|index| ndp::PrefixInformation { prefix: network(router * 10 + index), prefix_len: 64, on_link: true, autonomous: true, valid_lifetime: 86_400, preferred_lifetime: 3600 });
        let mac = Address([2, 0, 0, 0, 1, router as u8]);
        let options = ndp::Options {
            source_link: Some(mac),
            prefixes: prefixes.collect(),
            dns: [ndp::DnsServers { lifetime: 600, servers: (0..4).map(|index| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, router, 0x53 + index)).collect() }].into_iter().collect(),
            ..ndp::Options::default()
        };
        let message = ndp::Message::RouterAdvert { hop_limit: 64, managed: false, other: false, lifetime: 1800, reachable_time: 0, retransmit_time: 0, options };
        let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x100 + router);
        script.inject(&packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), mac, &packet::ndp(src, v6("ff02::1"), &message)));
    }
    let made = script.interface.addresses().iter().filter(|prefix| matches!(prefix.addr(), IpAddr::V6(addr) if addr.segments()[..2] == [0x2001, 0xdb8])).count();
    assert_eq!(made, 16, "as many addresses as Linux makes");
    assert_eq!(script.interface.dns_servers().len(), 8);
    // The first prefixes are on the link; what lies beyond goes through the router heard
    // of last among those that were taken.
    let next_hop = |dst: Ipv6Addr| script.stack.route(IpAddr::V6(dst)).unwrap().1;
    assert_eq!(next_hop(network(15) | Ipv6Addr::from(9u128)), IpAddr::V6(network(15) | Ipv6Addr::from(9u128)));
    assert_eq!(next_hop(network(16) | Ipv6Addr::from(9u128)), IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x107)));
}

#[test]
fn the_address_that_changes_gets_a_successor_before_it_stops_being_used() {
    let mut script = host(5);
    let week = 7 * 86_400;
    script.inject(&advert(9000, 30 * 86_400, week, |_| {}));
    let first = made(&script);
    assert_eq!(first.len(), 2);
    let source = |script: &Script| script.stack.route("2001:db8:ffff::1".parse().unwrap()).unwrap().2;
    let temporary = source(&script);
    // Within a day, a little before the old one stops being used for new connections,
    // there is a new one, and the stack opens its connections from that.
    let mut day = 0;
    while made(&script).len() == 2 {
        script.sleep(Duration::from_secs(3600));
        script.inject(&advert(9000, 30 * 86_400, week, |_| {}));
        day += 1;
        assert!(day <= 24, "no successor within a day");
    }
    assert!(day >= 21, "a successor after {day} hours");
    let now = made(&script);
    assert_eq!(now.len(), 3);
    let successor = *now.iter().find(|addr| !first.contains(addr)).unwrap();
    script.sleep(Duration::from_secs(10));
    assert_eq!(source(&script), IpAddr::V6(successor));
    assert_ne!(IpAddr::V6(successor), temporary);
    // The old one is kept for what still uses it, two days from when it was made.
    script.run_until(Instant::from_secs(2 * 86_400 + 1));
    let left = made(&script);
    assert!(!left.iter().any(|addr| IpAddr::V6(*addr) == temporary) && left.contains(&successor));
}

#[test]
fn an_address_a_host_made_that_another_host_has_is_made_anew() {
    let mut script = Script::with_stack(Stack::builder().seed([6; 32]), Interface::ethernet(OWN).accept_router_advertisements(true));
    script.sleep(Duration::from_secs(12));
    script.inject(&advert(1800, 86_400, 3600, |_| {}));
    // Both addresses are asked for first, each within a second.
    assert!(made(&script).is_empty());
    let mut asked: Vec<Ipv6Addr> = Vec::new();
    for _ in 0..10 {
        asked.extend(discovery(&mut script).into_iter().filter_map(|(_, src, _, message)| match message {
            ndp::Message::NeighborSolicit { target, .. } if src.is_unspecified() && target.segments()[0] == 0x2001 => Some(target),
            _ => None,
        }));
        if !asked.is_empty() {
            break;
        }
        script.sleep(Duration::from_millis(100));
    }
    // Another host says at once that it has the one that was asked for first.
    let taken = asked[0];
    assert_eq!(script.interface.address_status(taken.into()), Some(AddressStatus::Tentative));
    let claim = ndp::Message::NeighborAdvert { router: false, solicited: false, overriding: true, target: taken, options: ndp::Options { target_link: Some(Address([2, 0, 0, 0, 0, 9])), ..ndp::Options::default() } };
    script.inject(&packet::in_frame(Address([0x33, 0x33, 0, 0, 0, 1]), Address([2, 0, 0, 0, 0, 9]), &packet::ndp(taken, v6("ff02::1"), &claim)));
    assert_eq!(script.interface.address_status(taken.into()), None, "the address is given up");
    script.sleep(Duration::from_secs(3));
    // In its place there is another one, with another identifier.
    let addresses = made(&script);
    assert_eq!(addresses.len(), 2);
    assert!(!addresses.contains(&taken));
    assert!(addresses.iter().all(|addr| script.interface.address_status((*addr).into()) == Some(AddressStatus::Assigned)));
    let _ = (SocketAddr::from(([0, 0, 0, 0], 0)), Transport::Other);
}
