//! What a stack tells about itself: its counters and its connections.

use std::net::SocketAddr;
use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::{Interface, ListenOptions, Local, Stack, TcpOptions};
use tcpip_sim::packet::{Ip, echo_request, fragments};
use tcpip_sim::{Peer, Script, now};

#[test]
fn the_connections_of_a_stack_can_be_listed() {
    let mut script = Script::new();
    assert!(script.stack.connections().is_empty());
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peers: Vec<Peer> = (0..3).map(|index| Peer::new(&format!("10.0.0.2:{}", 40_000 + index), "10.0.0.1:80")).collect();
    for peer in &mut peers {
        peer.open(&mut script);
    }
    // A connection the stack opens itself, whose peer has not answered.
    let connecting = script.stack.tcp_connect(None, "10.0.0.9:443".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    let mut listed = script.stack.connections();
    listed.sort_by_key(|connection| connection.remote);
    assert_eq!(listed.len(), 4);
    assert_eq!(listed.iter().map(|connection| (connection.remote.port(), connection.info.state)).collect::<Vec<_>>(), [
        (40_000, State::Established),
        (40_001, State::Established),
        (40_002, State::Established),
        (443, State::SynSent),
    ]);
    assert!(listed[..3].iter().all(|connection| connection.local == "10.0.0.1:80".parse::<SocketAddr>().unwrap() && connection.info.mss == 1460));
    assert_eq!(listed[3].local, connecting.local_addr().unwrap());
    // One that is reset is gone from the list.
    let first = now(listener.try_accept().unwrap().accept()).unwrap();
    first.abort();
    assert_eq!((script.stack.connections().len(), script.stack.connection_count()), (4, 4), "the application still holds it, closed");
    assert!(script.stack.connections().iter().any(|connection| connection.info.state == State::Closed));
    drop(first);
    assert_eq!((script.stack.connections().len(), script.stack.connection_count()), (3, 3));
}

#[test]
fn every_layer_counts_what_passes_through_it() {
    let mut script = Script::new();
    // An echo request in three fragments, answered with a reply that leaves in two.
    let question = echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, &[1u8; 2500]);
    for fragment in fragments(&question, 1024, 1) {
        script.inject(&fragment);
    }
    // A packet of a protocol that nothing takes.
    script.inject(&Ip::new(Script::peer_v4(), Script::local_v4(), 99).build(b"nobody"));
    script.collect();
    while script.next_sent().is_some() {}
    // A connection that a peer opens and resets, and one the stack opens and gives up.
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.open(&mut script);
    peer.send(&mut script, Flags::RST, b"");
    let stream = script.stack.tcp_connect(None, "10.0.0.9:443".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.sleep(Duration::from_millis(1500));
    stream.abort();
    script.collect();
    let stats = script.stack.stats();
    let ip = stats.ip();
    assert_eq!((ip.received, ip.fragments_received, ip.reassembled, ip.delivered), (7, 3, 1, 5));
    assert_eq!((ip.fragments_sent, ip.sent), (2, 5), "a reply that left in two fragments, an ICMP error, a SYN-ACK and two SYNs");
    let icmp = stats.icmp();
    assert_eq!((icmp.received, icmp.echoes_answered, icmp.errors_sent, icmp.errors_received), (1, 1, 1, 0));
    let tcp = stats.tcp();
    assert_eq!((tcp.connections_accepted, tcp.connections_opened, tcp.resets_received, tcp.resets_sent, tcp.timeouts), (1, 1, 1, 0, 1));
    assert_eq!(script.interface.traffic().rx_packets, 7);
}

#[test]
fn connections_that_nobody_holds_any_more_are_no_more_than_the_stack_may_have() {
    let mut script = Script::with_stack(Stack::builder().seed([5; 32]).max_closed_connections(3), Interface::ip());
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peers: Vec<Peer> = (0..5).map(|index| Peer::new(&format!("10.0.0.2:{}", 40_000 + index), "10.0.0.1:80")).collect();
    // Five connections whose applications close them and let go; the peers never answer
    // the FIN.
    for index in 0..peers.len() {
        peers[index].open(&mut script);
        let stream = now(listener.try_accept().unwrap().accept()).unwrap();
        drop(stream);
        script.collect();
        let fin = peers[index].expect(&mut script);
        assert!(fin.flags.contains(Flags::FIN));
        // With the fourth and the fifth, the one that has waited longest is reset.
        if index >= 3 {
            let earliest = &mut peers[index - 3];
            let reset = earliest.expect(&mut script);
            assert!(reset.flags.contains(Flags::RST), "{reset:?}");
        }
        script.expect_nothing();
        assert_eq!(script.stack.connection_count(), (index + 1).min(3));
    }
    let mut left: Vec<u16> = script.stack.connections().iter().map(|connection| connection.remote.port()).collect();
    left.sort_unstable();
    assert_eq!(left, [40_002, 40_003, 40_004]);
    assert!(script.stack.connections().iter().all(|connection| connection.info.state == State::FinWait1));
}
