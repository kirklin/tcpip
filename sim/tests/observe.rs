//! What a stack tells about itself: its counters.

use tcpip_sim::Script;
use tcpip_sim::packet::{Ip, echo_request};

#[test]
fn every_layer_counts_what_passes_through_it() {
    let mut script = Script::new();
    // An echo request, and a packet of a protocol that nothing takes.
    script.inject(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data"));
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), 99).build(b"nobody"));
    script.collect();
    while script.next_sent().is_some() {}
    let stats = script.stack.stats();
    let ip = stats.ip();
    assert_eq!((ip.received, ip.delivered), (2, 2));
    assert_eq!(ip.sent, 1, "an echo reply");
    let icmp = stats.icmp();
    assert_eq!((icmp.received, icmp.echoes_answered), (1, 1));
    assert_eq!(script.interface.traffic().rx_packets, 2);
}
