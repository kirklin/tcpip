//! RFC 9293, appendix B: the requirements on closing connections, on IP options, on what the
//! application is told and may set, and on segments that someone else may have made up
//! (RFC 5961). Every test is named after the requirement it checks.

use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, ListenOptions, Received, TcpOptions, TcpStream};
use tcpip_sim::packet::Segment;
use tcpip_sim::{Peer, Script, now, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const FIN: Flags = Flags::FIN;
const RST: Flags = Flags::RST;
const PSH: Flags = Flags::PSH;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// Everything the stack has sent on the connection since the script last looked.
fn sent(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        segments.push(peer.expect(script));
    }
    segments
}

/// A connection that the stack has closed first and the peer after it: it lingers.
fn lingering(configure: impl FnOnce(&mut Peer)) -> (Script, Peer, TcpStream) {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), configure);
    stream.try_shutdown().unwrap();
    script.collect();
    assert!(peer.expect(&mut script).flags.contains(FIN));
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
    assert_eq!(stream.info().state, State::TimeWait);
    (script, peer, stream)
}

// Closing.

#[test]
fn shld_2_a_reset_may_carry_data() {
    let (mut script, mut peer, stream) = Script::established();
    peer.send(&mut script, RST, b"the reason, for whoever reads a trace");
    assert_eq!(stream.info().state, State::Closed);
    assert_eq!(stream.try_recv().err(), Some(Error::ConnectionReset), "the data of a reset is not the application's");
    script.expect_nothing();
}

#[test]
fn must_12_the_application_is_told_of_a_reset() {
    let (mut script, mut peer, stream) = Script::established();
    assert!(poll_once(stream.recv()).is_none());
    peer.send(&mut script, RST, b"");
    assert_eq!(now(stream.recv()).err(), Some(Error::ConnectionReset));
    assert_eq!(now(stream.send(bytes::Bytes::from_static(b"x"))).err(), Some(Error::ConnectionReset));
    assert_eq!(stream.try_shutdown().err(), Some(Error::ConnectionReset));
    // Whoever waits is woken.
    let (mut script, mut peer, stream) = Script::established();
    let woken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct Count(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl std::task::Wake for Count {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let waker = std::task::Waker::from(std::sync::Arc::new(Count(woken.clone())));
    assert!(stream.poll_recv(&mut std::task::Context::from_waker(&waker)).is_pending());
    peer.send(&mut script, RST, b"");
    assert_eq!(woken.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn may_1_a_connection_may_be_closed_in_both_directions_at_once() {
    // Dropping the stream closes it for reading and writing.
    let (mut script, mut peer, stream) = Script::established();
    drop(stream);
    script.collect();
    assert_eq!(peer.expect(&mut script).flags, FIN | ACK);
    peer.send(&mut script, ACK, b"");
    // The peer goes on sending: nobody is there to read it.
    peer.send(&mut script, ACK | PSH, b"into the void");
    assert_eq!(peer.expect(&mut script).flags, RST | ACK);
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn shld_3_a_reset_says_that_data_was_lost() {
    // Data that had arrived and was never read.
    let (mut script, mut peer, stream) = Script::established();
    peer.send(&mut script, ACK | PSH, b"never read");
    peer.expect(&mut script);
    drop(stream);
    script.collect();
    let reset = peer.expect(&mut script);
    assert_eq!((reset.flags, reset.seq), (RST | ACK, peer.ack));
    script.expect_nothing();
    // Data that arrives after the close.
    let (mut script, mut peer, stream) = Script::established();
    drop(stream);
    script.collect();
    peer.expect(&mut script);
    peer.send(&mut script, ACK | PSH, b"too late");
    assert_eq!(peer.expect(&mut script).flags, RST | ACK);
}

#[test]
fn must_13_a_closed_connection_lingers() {
    let (mut script, mut peer, stream) = lingering(|_| {});
    drop(stream);
    // For sixty seconds late segments are answered as the connection would have answered
    // them: the peer's FIN, sent again, is acknowledged again.
    script.sleep(secs(59));
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.seq, ack.ack), (ACK, peer.ack, peer.seq));
    // That starts the wait anew.
    script.sleep(secs(59));
    peer.send(&mut script, ACK, b"late data");
    assert_eq!(peer.expect(&mut script).flags, ACK);
    script.sleep(secs(1));
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, RST, "nothing is left of the connection");
    script.sleep(secs(3600));
    script.expect_nothing();
}

#[test]
fn a_reset_does_not_end_the_lingering() {
    // RFC 1337: a reset for a connection that lingers changes nothing.
    let (mut script, mut peer, _stream) = lingering(|_| {});
    peer.send(&mut script, RST, b"");
    script.expect_nothing();
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
}

#[test]
fn may_2_a_syn_reopens_a_connection_that_lingers() {
    let (mut script, mut peer, stream) = lingering(|_| {});
    drop(stream);
    // A SYN at a sequence number the old connection had used already is not a new connection.
    let mut old = Peer::v4(80);
    old.seq = peer.seq - 100;
    old.send(&mut script, SYN, b"");
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.ack), (ACK, peer.seq));
    // One beyond everything the old connection sent is.
    let mut again = Peer::v4(80);
    again.seq = peer.seq + 5000;
    again.open(&mut script);
    let stream = now(now(script.listeners[0].accept()).unwrap().accept()).unwrap();
    again.send(&mut script, ACK | PSH, b"a new connection");
    again.expect(&mut script);
    assert_eq!(script.read(&stream), b"a new connection");
}

#[test]
fn nothing_is_taken_beyond_a_fin_that_arrived_behind_a_gap() {
    let (mut script, mut peer, stream) = Script::established();
    let start = peer.seq;
    // The end of the stream and the FIN, ahead of what lies before them.
    let mut last = peer.segment(&script, ACK | FIN, b"end");
    last.seq = start.wrapping_add(100);
    script.inject(&last.build());
    peer.expect(&mut script);
    // A peer that goes on sending past its FIN: only what lies before the FIN is taken, and
    // the FIN closes the peer's half.
    let mut beyond = peer.segment(&script, ACK, &[7u8; 200]);
    beyond.seq = start;
    script.inject(&beyond.build());
    peer.seq = start.wrapping_add(104);
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    let data = script.read(&stream);
    assert_eq!((data.len(), &data[100..]), (103, &b"end"[..]));
    assert_eq!((stream.info().state, stream.try_recv()), (State::CloseWait, Ok(None)));
}

#[test]
fn a_syn_that_nothing_listens_for_leaves_the_lingering_as_it_is() {
    // The stack opened the connection, and closed it first.
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(Some("10.0.0.1:5000".parse().unwrap()), "10.0.0.2:6000".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:6000", "10.0.0.1:5000");
    peer.take(&mut script);
    stream.try_shutdown().unwrap();
    script.collect();
    assert!(peer.expect(&mut script).flags.contains(FIN));
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
    assert_eq!(stream.info().state, State::TimeWait);
    // A SYN beyond everything the connection used, as anyone may send who guesses half the
    // sequence space: it is acknowledged, and the connection lingers on.
    let mut forged = Peer::new("10.0.0.2:6000", "10.0.0.1:5000");
    forged.seq = peer.seq.wrapping_add(5000);
    forged.send(&mut script, SYN, b"");
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.ack), (ACK, peer.seq));
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK, "the FIN that is sent again is acknowledged as before");
}

#[test]
fn a_connection_that_lingers_answers_with_its_timestamps() {
    let (mut script, mut peer, _stream) = lingering(|peer| peer.timestamps = true);
    script.sleep(secs(1));
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    let ack = peer.expect(&mut script);
    let (value, echo) = ack.options.timestamp.expect("the timestamps the connection used");
    assert_eq!(echo, peer.timestamp(&script));
    // A second later the clock has moved on, and the echo with the peer's.
    script.sleep(secs(1));
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    let (later, echo) = peer.expect(&mut script).options.timestamp.unwrap();
    assert_eq!((later.wrapping_sub(value), echo), (1000, peer.timestamp(&script)));
}

#[test]
fn shld_4_timestamps_tell_a_new_connection_from_an_old_one() {
    let (mut script, peer, stream) = lingering(|peer| peer.timestamps = true);
    drop(stream);
    script.sleep(secs(1));
    // The sequence number says nothing here: it is below what the old connection used. The
    // timestamp is later than any of the old connection.
    let mut again = Peer::v4(80);
    again.timestamps = true;
    again.seq = peer.seq.wrapping_sub(50_000);
    let answer = again.open(&mut script);
    assert!(answer.options.timestamp.is_some());
    assert!(script.listeners[0].try_accept().is_ok());
}

// IP options.

#[test]
fn must_50_ip_options_tcp_does_not_know_are_ignored() {
    let (mut script, mut peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"behind options");
    // An option nobody has assigned, a no-operation, the end of the list.
    segment.ip.options = vec![30, 6, 1, 2, 3, 4, 1, 0];
    script.inject(&segment.build());
    peer.seq += 14;
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(script.read(&stream), b"behind options");
}

#[test]
fn may_10_the_ip_timestamp_option_is_passed_over() {
    let (mut script, peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"stamped");
    segment.ip.options = vec![68, 8, 5, 0, 0, 0, 0, 0];
    script.inject(&segment.build());
    let ack = script.expect();
    assert_eq!(ack.payload.len(), 20, "the answer carries no IP option and no TCP option");
    assert_eq!(script.read(&stream), b"stamped");
}

#[test]
fn may_11_the_record_route_option_is_passed_over() {
    let (mut script, mut peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"recorded");
    segment.ip.options = vec![7, 7, 4, 0, 0, 0, 0, 0];
    script.inject(&segment.build());
    peer.seq += 8;
    peer.expect(&mut script);
    assert_eq!(script.read(&stream), b"recorded");
}

/// Sends a segment with a source route to an established connection and returns the script.
fn source_routed() -> (Script, Peer, TcpStream) {
    let (mut script, peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"by a route of its own");
    segment.ip.options = vec![131, 7, 4, 10, 0, 0, 9, 0];
    script.inject(&segment.build());
    (script, peer, stream)
}

#[test]
fn must_51_the_application_cannot_name_a_source_route() {
    // Source routes are not supported in either direction: nothing the application can set
    // puts an option into the IP header of what the stack sends.
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"data");
    let packet = script.next_sent().unwrap().1.bytes;
    assert_eq!(packet[0], 0x45, "an IPv4 header of twenty bytes");
}

#[test]
fn must_52_a_segment_with_a_source_route_is_dropped() {
    let (mut script, _peer, stream) = source_routed();
    script.expect_nothing();
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    assert_eq!(script.stack.stats().dropped(DropReason::SourceRoute), 1);
}

#[test]
fn must_53_no_return_route_is_built() {
    let (mut script, mut peer, stream) = source_routed();
    // The connection goes on by its own route.
    peer.send(&mut script, ACK | PSH, b"plain");
    let answer = script.expect();
    assert_eq!((answer.dst, answer.payload.len()), (Script::peer_v4(), 20));
    assert_eq!(script.read(&stream), b"plain");
}

#[test]
fn shld_24_a_later_source_route_is_dropped_like_the_first() {
    let (mut script, peer, _stream) = source_routed();
    let mut segment = peer.segment(&script, ACK | PSH, b"by another route");
    segment.ip.options = vec![137, 7, 4, 10, 0, 0, 8, 0];
    script.inject(&segment.build());
    script.expect_nothing();
    assert_eq!(script.stack.stats().dropped(DropReason::SourceRoute), 2);
}

// What the application is told and may set.

#[test]
fn must_47_errors_are_reported() {
    // Through the calls of the stream.
    let (mut script, mut peer, stream) = Script::established();
    peer.send(&mut script, RST, b"");
    assert_eq!(stream.try_recv().err(), Some(Error::ConnectionReset));
    // And through the counters of the stack, with a reason for everything it dropped.
    let mut wrong = peer.segment(&script, ACK, b"x");
    wrong.checksum_error = 3;
    script.inject(&wrong.build());
    let drops: Vec<_> = script.stack.stats().drops().collect();
    assert_eq!(drops, [(DropReason::TransportChecksum, 1)]);
}

#[test]
fn must_48_the_application_sets_the_service_class() {
    let options = TcpOptions { tos: 0xb8, ..TcpOptions::default() };
    let (mut script, _peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |_| {});
    script.write(&stream, b"expedited");
    assert_eq!(script.expect().tos, 0xb8);
    // On a connection the stack opens, from the SYN on.
    let options = TcpOptions { tos: 0x28, ..TcpOptions::default() };
    let _stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), options).into_stream().unwrap();
    script.collect();
    assert_eq!(script.expect().tos, 0x28);
}

#[test]
fn shld_22_the_service_class_reaches_ip_unchanged() {
    for tos in [0x00, 0x20, 0xb8, 0xfc] {
        let options = TcpOptions { tos, ..TcpOptions::default() };
        let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |_| {});
        script.write(&stream, b"data");
        peer.send(&mut script, ACK | PSH, b"data");
        stream.try_shutdown().unwrap();
        script.collect();
        while let Some((_, packet)) = script.next_sent() {
            assert_eq!(packet.parse().tos, tos);
        }
    }
}

#[test]
fn shld_21_the_service_class_can_change_during_a_connection() {
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"one");
    assert_eq!(script.expect().tos, 0);
    stream.set_tos(0x48).unwrap();
    script.sleep(ms(200));
    assert_eq!(script.expect().tos, 0x48, "what goes again goes with the new class");
}

#[test]
fn shld_23_the_stack_does_not_change_the_service_class_on_its_own() {
    // Data, retransmissions, acknowledgments and the FIN of a connection all carry the class
    // it was given.
    let options = TcpOptions { tos: 0x68, ..TcpOptions::default() };
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |_| {});
    script.write(&stream, &[1u8; 5000]);
    script.sleep(secs(2));
    peer.send(&mut script, ACK | PSH, b"data");
    drop(stream);
    script.sleep(secs(2));
    let mut count = 0;
    while let Some((_, packet)) = script.next_sent() {
        assert_eq!(packet.parse().tos, 0x68);
        count += 1;
    }
    assert!(count > 6, "{count}");
}

#[test]
fn may_9_the_application_learns_the_service_class_of_the_peer() {
    let (mut script, peer, stream) = Script::established();
    assert_eq!(stream.info().peer_tos, 0);
    let mut segment = peer.segment(&script, ACK | PSH, b"x");
    segment.ip.tos = 0xb9;
    script.inject(&segment.build());
    assert_eq!(stream.info().peer_tos, 0xb9);
}

#[test]
fn may_14_what_is_held_back_goes_out_when_the_application_says_so() {
    // There is no call to flush; a cork that is taken off does the same.
    let options = TcpOptions { cork: true, ..TcpOptions::default() };
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |_| {});
    script.write(&stream, b"held ");
    script.write(&stream, b"back");
    script.sleep(secs(10));
    script.expect_nothing();
    // A full segment is not held back by a cork.
    script.write(&stream, &[0u8; 1460]);
    assert_eq!(peer.expect(&mut script).data.len(), 1460);
    peer.send(&mut script, ACK, b"");
    script.expect_nothing();
    stream.set_cork(false).unwrap();
    script.collect();
    assert_eq!(peer.expect(&mut script).data.len(), 9);
}

// Segments that someone else may have made up (RFC 5961).

#[test]
fn may_12_a_reset_is_believed_only_at_the_exact_sequence_number() {
    let (mut script, mut peer, stream) = Script::established();
    // In the window but not at what is expected next: the peer is asked.
    let mut reset = peer.segment(&script, RST, b"");
    reset.seq = peer.seq + 1000;
    script.inject(&reset.build());
    let challenge = peer.expect(&mut script);
    assert_eq!((challenge.flags, challenge.seq, challenge.ack), (ACK, peer.ack, peer.seq));
    assert_eq!(stream.info().state, State::Established);
    // Outside the window: dropped without a word.
    reset.seq = peer.seq + 70_000;
    script.inject(&reset.build());
    reset.seq = peer.seq - 1;
    script.inject(&reset.build());
    script.expect_nothing();
    assert_eq!(stream.info().state, State::Established);
    // At exactly what is expected next: the connection is reset.
    peer.send(&mut script, RST, b"");
    assert_eq!(stream.info().state, State::Closed);
}

#[test]
fn may_12_a_syn_on_an_open_connection_is_answered_with_what_the_connection_is_at() {
    let (mut script, mut peer, stream) = Script::established();
    for seq in [peer.seq, peer.seq + 5000, peer.seq.wrapping_sub(1000), peer.seq + 100_000] {
        let mut syn = peer.segment(&script, SYN, b"");
        syn.seq = seq;
        script.inject(&syn.build());
        script.sleep(ms(500));
    }
    let challenges = sent(&mut script, &mut peer);
    assert_eq!(challenges.len(), 4);
    assert!(challenges.iter().all(|challenge| (challenge.flags, challenge.seq, challenge.ack) == (ACK, peer.ack, peer.seq)));
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn may_12_an_acknowledgment_from_too_long_ago_is_asked_about() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    peer.expect(&mut script);
    peer.send(&mut script, ACK, b"");
    // The peer's largest window was 65,535: an acknowledgment further back than that cannot
    // be from this connection as it is.
    let mut old = peer.segment(&script, ACK | PSH, b"made up");
    old.ack = peer.ack.wrapping_sub(70_000);
    script.inject(&old.build());
    let challenge = peer.expect(&mut script);
    assert_eq!((challenge.flags, challenge.ack), (ACK, peer.seq));
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock), "its data is not taken");
    // One that acknowledges what was never sent is answered and dropped too.
    old.ack = peer.ack.wrapping_add(10);
    script.sleep(ms(500));
    script.inject(&old.build());
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    // An old one within the window is a duplicate and does no harm: the data is taken.
    old.ack = peer.ack.wrapping_sub(3);
    script.inject(&old.build());
    assert_eq!(script.read(&stream), b"made up");
}

#[test]
fn may_12_challenges_are_sent_no_faster_than_two_a_second() {
    let (mut script, mut peer, _stream) = Script::established();
    let mut reset = peer.segment(&script, RST, b"");
    reset.seq = peer.seq + 10;
    for _ in 0..20 {
        script.inject(&reset.build());
    }
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
    script.sleep(ms(499));
    script.inject(&reset.build());
    script.expect_nothing();
    script.sleep(ms(1));
    script.inject(&reset.build());
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
}

#[test]
fn acknowledgments_that_are_turned_away_are_answered_no_faster_than_challenges() {
    let (mut script, mut peer, stream) = Script::established();
    // Three kinds of segment without data that the connection turns away: one from before
    // the window, one from beyond it, and one that acknowledges what was never sent. Two
    // ends that held each other's acknowledgments for such would answer each other without
    // end; each kind is answered, but only one answer leaves in half a second.
    let mut before = peer.segment(&script, ACK, b"");
    before.seq = peer.seq.wrapping_sub(1000);
    let mut beyond = peer.segment(&script, ACK, b"");
    beyond.seq = peer.seq.wrapping_add(1 << 20);
    let mut unsent = peer.segment(&script, ACK, b"");
    unsent.ack = peer.ack.wrapping_add(1000);
    for _ in 0..5 {
        for turned_away in [&before, &beyond, &unsent] {
            script.inject(&turned_away.build());
        }
    }
    let answers = sent(&mut script, &mut peer);
    assert_eq!(answers.len(), 1);
    assert_eq!((answers[0].flags, answers[0].seq, answers[0].ack), (ACK, peer.ack, peer.seq));
    script.sleep(ms(500));
    for turned_away in [&beyond, &unsent, &before] {
        script.inject(&turned_away.build());
        assert_eq!(sent(&mut script, &mut peer).len(), 1);
        script.sleep(ms(500));
    }
    // One that carries data is answered every time: the peer learns from the answers what
    // it has to send again.
    peer.send(&mut script, ACK | PSH, b"data");
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    let mut again = peer.segment(&script, ACK | PSH, b"data");
    again.seq = peer.seq.wrapping_sub(4);
    for _ in 0..3 {
        script.inject(&again.build());
        let answer = peer.expect(&mut script);
        assert_eq!((answer.flags, answer.ack), (ACK, peer.seq));
    }
    assert_eq!(script.read(&stream), b"data");
}

#[test]
fn an_acknowledgment_that_later_data_overtook_is_taken() {
    let (mut script, mut peer, stream) = Script::established();
    stream.try_send(&mut bytes::Bytes::from_static(b"to the peer")).unwrap();
    script.collect();
    sent(&mut script, &mut peer);
    // The peer acknowledges that, then sends data of its own, which overtakes the
    // acknowledgment on the way: both arrive at once, the data first.
    let acknowledgment = peer.segment(&script, ACK, b"");
    let data = peer.segment(&script, ACK | PSH, b"from the peer");
    peer.seq = peer.seq.wrapping_add(13);
    let frames = [data.build(), acknowledgment.build()];
    script.inject_all(frames.iter().map(|frame| Received::borrowed(frame)));
    // The acknowledgment lies before what the stack has received, but not before what it
    // acknowledged last: it is taken, and needs no answer of its own.
    let answers = sent(&mut script, &mut peer);
    assert_eq!(answers.len(), 1);
    assert_eq!((answers[0].flags, answers[0].ack), (ACK, peer.seq));
    assert_eq!(stream.info().bytes_acked, 11);
    assert_eq!(script.read(&stream), b"from the peer");
    assert_eq!(script.stack.stats().dropped(DropReason::OutOfWindow), 0);
}

#[test]
fn an_acknowledgment_at_an_edge_that_seemed_to_shrink_is_taken() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.wscale = Some(7));
    stream.try_send(&mut bytes::Bytes::from_static(b"to the peer")).unwrap();
    script.collect();
    sent(&mut script, &mut peer);
    // The peer has sent 100 bytes up to an edge it was told of, and the window that it was
    // told of since seemed to end before them: as Linux does, it puts that edge in its
    // acknowledgment, which comes after the stack has acknowledged the 100 bytes.
    peer.send(&mut script, ACK | PSH, &[5u8; 100]);
    script.sleep(ms(500));
    assert_eq!(sent(&mut script, &mut peer).last().unwrap().ack, peer.seq);
    let mut acknowledgment = peer.segment(&script, ACK, b"");
    acknowledgment.seq = peer.seq.wrapping_sub(100);
    script.inject(&acknowledgment.build());
    assert_eq!(stream.info().bytes_acked, 11);
    // The peer may not know what the stack has: it is told.
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (ACK, peer.seq));
    assert_eq!(script.stack.stats().dropped(DropReason::OutOfWindow), 0);
}

/// A connection on which the stack has sent two full packets and the peer has closed before
/// any of them reached it. Returns the acknowledgment number before and after the data.
fn closed_before_the_data_arrived(script: &mut Script, peer: &mut Peer, stream: &TcpStream) -> (u32, u32) {
    let before = peer.ack;
    let packet = stream.info().mss as usize;
    stream.try_send(&mut bytes::Bytes::from(vec![7u8; 2 * packet])).unwrap();
    script.collect();
    sent(script, peer);
    let after = peer.ack;
    assert_eq!(after.wrapping_sub(before) as usize, 2 * packet);
    peer.ack = before;
    peer.send(script, FIN | ACK, b"");
    assert_eq!(sent(script, peer).last().unwrap().ack, peer.seq);
    assert_eq!(stream.info().state, State::CloseWait);
    (before, after)
}

#[test]
fn a_fin_that_comes_again_with_a_newer_acknowledgment_is_taken_for_it() {
    let (mut script, mut peer, stream) = Script::established();
    let (before, after) = closed_before_the_data_arrived(&mut script, &mut peer, &stream);
    // The peer has not had the acknowledgment of its FIN yet: as a BSD system does, it sends
    // the FIN again with the segment that acknowledges the data.
    peer.ack = after;
    let mut again = peer.segment(&script, FIN | ACK, b"");
    again.seq = peer.seq.wrapping_sub(1);
    script.inject(&again.build());
    assert_eq!(stream.info().bytes_acked, u64::from(after.wrapping_sub(before)));
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (ACK, peer.seq));
    script.expect_nothing();
    let stats = script.stack.stats();
    assert_eq!((stats.dropped(DropReason::Duplicate), stats.dropped(DropReason::OutOfWindow)), (1, 0));
}

#[test]
fn a_fin_that_later_segments_overtook_is_sent_again_and_old() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    let (before, after) = closed_before_the_data_arrived(&mut script, &mut peer, &stream);
    let all = u64::from(after.wrapping_sub(before));
    // The peer sends its FIN again with an acknowledgment of the first packet, and a little
    // later a segment that acknowledges all of the data, which arrives first.
    script.sleep(ms(5));
    peer.ack = before.wrapping_add(stream.info().mss);
    let mut overtaken = peer.segment(&script, FIN | ACK, b"");
    overtaken.seq = peer.seq.wrapping_sub(1);
    script.sleep(ms(5));
    peer.ack = after;
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().bytes_acked, all);
    script.expect_nothing();
    // Older than the timestamps allow, the FIN that comes last is answered and dropped, and
    // what it acknowledges is not taken.
    script.inject(&overtaken.build());
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (ACK, peer.seq));
    assert_eq!(stream.info().bytes_acked, all);
    let stats = script.stack.stats();
    assert_eq!((stats.dropped(DropReason::Duplicate), stats.dropped(DropReason::OutOfWindow)), (1, 0));
}
