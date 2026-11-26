//! What a stack tells about itself: its counters, its connections, and the record of what
//! happens to them.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::State;
use tcpip::tcp::probe::Probe;
use tcpip::wire::tcp::Flags;
use tcpip::{Datagram, Instant, Interface, ListenOptions, Local, Stack, TcpOptions, UdpOptions};
use tcpip_sim::packet::{echo_request, fragments, udp};
use tcpip_sim::{Peer, Script, now};

const SYN: Flags = Flags::SYN;
const ACK: Flags = Flags::ACK;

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

/// A probe that writes down what it is told.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Probe for Log {
    fn state(&self, now: Instant, _local: SocketAddr, remote: SocketAddr, from: State, to: State) {
        self.0.lock().unwrap().push(format!("{} {}: {from:?} to {to:?}", now.as_millis(), remote.port()));
    }

    fn window(&self, _now: Instant, _local: SocketAddr, _remote: SocketAddr, window: u32, threshold: u32) {
        self.0.lock().unwrap().push(format!("window {window} threshold {}", if threshold == u32::MAX { "none".into() } else { threshold.to_string() }));
    }

    fn lost(&self, _now: Instant, _local: SocketAddr, _remote: SocketAddr, bytes: u64) {
        self.0.lock().unwrap().push(format!("lost {bytes}"));
    }

    fn sent_again(&self, _now: Instant, _local: SocketAddr, _remote: SocketAddr, bytes: u64) {
        self.0.lock().unwrap().push(format!("again {bytes}"));
    }

    fn round_trip(&self, _now: Instant, _local: SocketAddr, _remote: SocketAddr, latest: Duration, smoothed: Duration) {
        self.0.lock().unwrap().push(format!("round trip {} smoothed {}", latest.as_millis(), smoothed.as_millis()));
    }
}

#[test]
fn a_probe_is_told_what_happens_to_a_connection() {
    let log = Arc::new(Log::default());
    let mut script = Script::with_stack(Stack::builder().seed([3; 32]).probe(log.clone()), Interface::ip());
    let options = TcpOptions { congestion: tcpip::tcp::Algorithm::Reno, ..TcpOptions::default() };
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection: options, ..ListenOptions::default() }).unwrap();
    let mut peer = Peer::v4(80);
    // The handshake, with twenty milliseconds between the stack's answer and the peer's.
    peer.send(&mut script, SYN, b"");
    peer.expect(&mut script);
    script.sleep(Duration::from_millis(20));
    peer.send(&mut script, ACK, b"");
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    assert_eq!(log.take(), [
        format!("0 {}: Closed to SynReceived", peer.addr.port()),
        "window 14600 threshold none".into(),
        format!("20 {}: SynReceived to Established", peer.addr.port()),
        "round trip 20 smoothed 20".into(),
    ]);
    // Data that nobody acknowledges: the timer runs out, the data counts as lost and goes
    // again, and the window starts over.
    script.write(&stream, &[7u8; 1000]);
    peer.expect(&mut script);
    assert!(log.take().is_empty());
    script.sleep(Duration::from_millis(250));
    assert_eq!(log.take(), ["window 1460 threshold 2920", "lost 1000", "again 1000"]);
    // The peer acknowledges, and then closes; the stack closes too and lingers.
    peer.expect(&mut script);
    peer.send(&mut script, ACK, b"");
    assert_eq!(log.take(), ["window 2460 threshold 2920"]);
    peer.send(&mut script, ACK | Flags::FIN, b"");
    stream.try_shutdown().unwrap();
    script.collect();
    let told = log.take();
    assert_eq!(told, [format!("270 {}: Established to CloseWait", peer.addr.port()), format!("270 {}: CloseWait to LastAck", peer.addr.port())]);
    // A stack without a probe goes the same way and tells nobody.
    drop(stream);
}

#[test]
fn every_layer_counts_what_passes_through_it() {
    let mut script = Script::new();
    let socket = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    // A datagram in three fragments, answered with one that leaves in two.
    let question = udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:53".parse().unwrap(), &[1u8; 3000]);
    for fragment in fragments(&question, 1024, 1) {
        script.inject(&fragment);
    }
    let received = socket.try_recv().unwrap();
    socket.try_send(&[received.reply(Bytes::from(vec![2u8; 2000]))]).unwrap();
    // A datagram for nobody, and an echo request.
    script.inject(&udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:54".parse().unwrap(), b"nobody"));
    script.inject(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data"));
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
    assert_eq!((ip.received, ip.fragments_received, ip.reassembled, ip.delivered, ip.forwarded), (8, 3, 1, 6, 0));
    assert_eq!((ip.fragments_sent, ip.sent), (2, 6), "an answer that left in two fragments, two ICMP messages, a SYN-ACK and two SYNs");
    let udp_counts = stats.udp();
    assert_eq!((udp_counts.received, udp_counts.sent), (1, 1));
    let icmp = stats.icmp();
    assert_eq!((icmp.received, icmp.echoes_answered, icmp.errors_sent, icmp.errors_received), (1, 1, 1, 0));
    let tcp = stats.tcp();
    assert_eq!((tcp.connections_accepted, tcp.connections_opened, tcp.resets_received, tcp.resets_sent, tcp.timeouts), (1, 1, 1, 0, 1));
    assert_eq!(script.interface.traffic().rx_packets, 8);
    let _ = Datagram::to("10.0.0.2:1".parse().unwrap(), Bytes::new());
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
