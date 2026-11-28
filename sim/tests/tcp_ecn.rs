//! Explicit congestion notification (RFC 3168; RFC 9293, SHLD-8): the handshake that agrees
//! on it, the packets that may be marked, the echo of a mark and the answer to it.

use std::time::Duration;

use tcpip::tcp::{Algorithm, Ecn};
use tcpip::wire::tcp::Flags;
use tcpip::{ListenOptions, Local, TcpOptions, TcpStream};
use tcpip_sim::packet::{Segment, Transport};
use tcpip_sim::{Peer, Script, now};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const ECE: Flags = Flags::ECE;
const CWR: Flags = Flags::CWR;
const PSH: Flags = Flags::PSH;
/// The two bits of the type of service byte, and what they say.
const ECN_BITS: u8 = 3;
const NOT_CAPABLE: u8 = 0;
const CAPABLE: u8 = 2;
const MARKED: u8 = 3;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// The next packet the stack has sent on the connection: its ECN bits and its segment.
fn next(script: &mut Script, peer: &mut Peer) -> (u8, Segment) {
    let (_, sent) = script.next_sent().expect("the stack has sent a packet");
    let parsed = sent.parse();
    let Transport::Tcp(segment) = parsed.transport else { panic!("{parsed:?}") };
    if segment.seq == peer.ack {
        peer.ack = peer.ack.wrapping_add(segment.seq_len());
    }
    (parsed.tos & ECN_BITS, segment)
}

/// A connection that a peer opens with a SYN that has the flags `asks` besides, to a
/// listener whose connections have `options`. Returns the flags of the answer too.
fn accept(asks: Flags, options: TcpOptions) -> (Script, Peer, TcpStream, Flags) {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection: options, ..ListenOptions::default() }).unwrap();
    let mut peer = Peer::v4(80);
    peer.mss = Some(1000);
    peer.sack = true;
    peer.send(&mut script, SYN | asks, b"");
    let answer = peer.expect(&mut script);
    script.sleep(ms(100));
    peer.send(&mut script, ACK, b"");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.listeners.push(listener);
    (script, peer, stream, answer.flags)
}

fn reno() -> TcpOptions {
    TcpOptions { congestion: Algorithm::Reno, pacing: false, ..TcpOptions::default() }
}

#[test]
fn shld_8_a_peer_that_asks_for_congestion_notification_gets_it() {
    let (mut script, mut peer, stream, answer) = accept(ECE | CWR, reno());
    assert_eq!(answer, SYN | ACK | ECE, "the answer agrees with one of the two flags");
    // Data may be marked on its way; an acknowledgment without data may not.
    script.write(&stream, &[1u8; 2000]);
    assert_eq!(next(&mut script, &mut peer).0, CAPABLE);
    assert_eq!(next(&mut script, &mut peer).0, CAPABLE);
    peer.send(&mut script, ACK | PSH, b"data");
    let (bits, ack) = next(&mut script, &mut peer);
    assert_eq!((bits, ack.data.len(), ack.flags), (NOT_CAPABLE, 0, ACK));
}

#[test]
fn two_ends_that_open_at_once_agree_on_what_both_asked_for() {
    let mut script = Script::new();
    let options = TcpOptions { ecn: Ecn::On, ..reno() };
    let stream = script.stack.tcp_connect(Some("10.0.0.1:5000".parse().unwrap()), "10.0.0.2:6000".parse().unwrap(), options).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:6000", "10.0.0.1:5000");
    peer.wscale = Some(7);
    peer.window = 1000;
    assert_eq!(peer.expect(&mut script).flags, SYN | ECE | CWR);
    // The peer's SYN crosses the stack's, and asks for congestion notification too.
    peer.send(&mut script, SYN | ECE | CWR, b"");
    assert_eq!(peer.expect(&mut script).flags, SYN | ACK | ECE, "the answer agrees");
    // The peer's answer to the stack's SYN: the window of a SYN is not scaled.
    peer.seq = 1000;
    peer.send(&mut script, SYN | ACK, b"");
    let info = stream.info();
    assert_eq!((info.state, info.peer_window), (tcpip::tcp::State::Established, 1000));
    script.write(&stream, &[1u8; 500]);
    assert_eq!(next(&mut script, &mut peer).0, CAPABLE);
}

#[test]
fn congestion_notification_takes_both_ends() {
    // A peer that does not ask.
    let (mut script, mut peer, stream, answer) = accept(Flags::NONE, reno());
    assert_eq!(answer, SYN | ACK);
    script.write(&stream, &[1u8; 1000]);
    assert_eq!(next(&mut script, &mut peer).0, NOT_CAPABLE);
    // A listener that was told not to agree.
    let (mut script, mut peer, stream, answer) = accept(ECE | CWR, TcpOptions { ecn: Ecn::Off, ..reno() });
    assert_eq!(answer, SYN | ACK);
    script.write(&stream, &[1u8; 1000]);
    assert_eq!(next(&mut script, &mut peer).0, NOT_CAPABLE);
    // A congestion control that has no answer to a mark.
    let (_, _, _, answer) = accept(ECE | CWR, TcpOptions { congestion: Algorithm::Bbr, ..TcpOptions::default() });
    assert_eq!(answer, SYN | ACK);
    // One flag alone asks for nothing.
    let (_, _, _, answer) = accept(ECE, reno());
    assert_eq!(answer, SYN | ACK);
}

#[test]
fn a_connection_asks_for_congestion_notification_when_it_is_told_to() {
    let dial = |options: TcpOptions| {
        let mut script = Script::new();
        let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), options).into_stream().unwrap();
        script.collect();
        let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
        let syn = peer.expect(&mut script);
        (script, peer, stream, syn)
    };
    // Left alone it does not ask.
    assert_eq!(dial(reno()).3.flags, SYN);
    // Told to, it does, and the peer agrees.
    let (mut script, mut peer, stream, syn) = dial(TcpOptions { ecn: Ecn::On, ..reno() });
    assert_eq!(syn.flags, SYN | ECE | CWR);
    peer.send(&mut script, SYN | ACK | ECE, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
    script.write(&stream, &[1u8; 1000]);
    assert_eq!(next(&mut script, &mut peer).0, CAPABLE);
    // A peer that does not agree.
    let (mut script, mut peer, stream, _) = dial(TcpOptions { ecn: Ecn::On, ..reno() });
    peer.send(&mut script, SYN | ACK, b"");
    peer.expect(&mut script);
    script.write(&stream, &[1u8; 1000]);
    assert_eq!(next(&mut script, &mut peer).0, NOT_CAPABLE);
    // A SYN that asks and gets no answer goes again without asking (RFC 3168, section
    // 6.1.1.1).
    let (mut script, mut peer, _stream, syn) = dial(TcpOptions { ecn: Ecn::On, ..reno() });
    assert_eq!(syn.flags, SYN | ECE | CWR);
    script.sleep(Duration::from_secs(1));
    assert_eq!(peer.expect(&mut script).flags, SYN);
}

#[test]
fn a_mark_is_echoed_until_the_peer_has_slowed_down() {
    let (mut script, mut peer, stream, _) = accept(ECE | CWR, reno());
    let data = |script: &Script, peer: &Peer, bits: u8, flags: Flags| {
        let mut segment = peer.segment(script, ACK | flags, &[7u8; 500]);
        segment.ip.tos = bits;
        segment.build()
    };
    // Sixteen segments use up the acknowledgments a new connection sends at once.
    for _ in 0..16 {
        let frame = data(&script, &peer, CAPABLE, Flags::NONE);
        script.inject(&frame);
        peer.seq = peer.seq.wrapping_add(500);
        assert_eq!(next(&mut script, &mut peer).1.flags, ACK);
    }
    // A segment that a router has marked is acknowledged at once, with the echo.
    let frame = data(&script, &peer, MARKED, Flags::NONE);
    script.inject(&frame);
    peer.seq = peer.seq.wrapping_add(500);
    assert_eq!(next(&mut script, &mut peer).1.flags, ACK | ECE);
    // So is everything after it, marked or not.
    for _ in 0..2 {
        let frame = data(&script, &peer, CAPABLE, Flags::NONE);
        script.inject(&frame);
        peer.seq = peer.seq.wrapping_add(500);
    }
    assert_eq!(next(&mut script, &mut peer).1.flags, ACK | ECE);
    script.write(&stream, b"reply");
    assert_eq!(next(&mut script, &mut peer).1.flags, ACK | PSH | ECE);
    // The peer says that it has reduced its window: the echo stops.
    for flags in [CWR, Flags::NONE] {
        let frame = data(&script, &peer, CAPABLE, flags);
        script.inject(&frame);
        peer.seq = peer.seq.wrapping_add(500);
    }
    assert_eq!(next(&mut script, &mut peer).1.flags, ACK);
    // A mark on the very segment that says so starts it again.
    let frame = data(&script, &peer, MARKED, CWR);
    script.inject(&frame);
    peer.seq = peer.seq.wrapping_add(500);
    assert_eq!(next(&mut script, &mut peer).1.flags, ACK | ECE);
    assert_eq!(script.read(&stream).len(), 22 * 500);
}

#[test]
fn an_echoed_mark_reduces_the_window_once_and_nothing_is_sent_again() {
    for (algorithm, threshold) in [(Algorithm::Reno, 5000), (Algorithm::Cubic, 8500)] {
        let (mut script, mut peer, stream, _) = accept(ECE | CWR, TcpOptions { congestion: algorithm, pacing: false, ..TcpOptions::default() });
        let base = peer.ack;
        let ack = |script: &mut Script, peer: &Peer, segments: u32, flags: Flags| {
            let mut segment = peer.segment(script, ACK | flags, b"");
            segment.ack = base.wrapping_add(segments * 1000);
            script.inject(&segment.build());
        };
        script.write(&stream, &vec![1u8; 14_000]);
        for _ in 0..10 {
            assert_eq!(next(&mut script, &mut peer).1.flags.without(PSH), ACK);
        }
        script.sleep(ms(100));
        // The peer echoes a mark on the first segment.
        ack(&mut script, &peer, 1, ECE);
        let info = stream.info();
        assert_eq!((info.slow_start_threshold, info.recoveries, info.bytes_lost), (threshold, 1, 0), "{}", info.congestion);
        // The window comes down as data is delivered. The next new data says that it has.
        ack(&mut script, &peer, 4, ECE);
        ack(&mut script, &peer, 8, ECE);
        let mut sent = Vec::new();
        while script.next_sent_pending() {
            sent.push(next(&mut script, &mut peer));
        }
        assert!(!sent.is_empty(), "{}", stream.info().congestion);
        assert_eq!(sent[0].1.flags.without(PSH), ACK | CWR, "{}", stream.info().congestion);
        assert!(sent[1..].iter().all(|(_, segment)| !segment.flags.contains(CWR)));
        assert!(sent.iter().all(|(bits, segment)| *bits == CAPABLE && !segment.data.is_empty()));
        // More echoes in the same window change nothing more.
        ack(&mut script, &peer, 10, ECE);
        let info = stream.info();
        assert_eq!((info.slow_start_threshold, info.recoveries, info.bytes_retransmitted), (threshold, 1, 0));
        assert!(info.congestion_window <= threshold + 1000, "{info:?}");
    }
}

#[test]
fn what_is_sent_again_may_not_be_marked() {
    let (mut script, mut peer, stream, _) = accept(ECE | CWR, reno());
    script.write(&stream, &[1u8; 1000]);
    assert_eq!(next(&mut script, &mut peer).0, CAPABLE);
    // The probe for the end of the flight, and the timeout after it.
    script.sleep(Duration::from_secs(2));
    let mut again = 0;
    while script.next_sent_pending() {
        let (bits, segment) = next(&mut script, &mut peer);
        assert_eq!((bits, segment.data.len()), (NOT_CAPABLE, 1000));
        again += 1;
    }
    assert!(again >= 2);
}
