//! Loss recovery as the sender of data: RACK-TLP (RFC 8985), duplicate acknowledgments
//! without SACK (RFC 6582, RFC 3042), proportional rate reduction (RFC 9937), F-RTO (RFC
//! 5682), reductions that are taken back (RFC 2883, RFC 3522), the congestion controls, and
//! pacing.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tcpip::tcp::{Algorithm, Congestion, CongestionEvent, RateSample, Sender};
use tcpip::wire::tcp::Flags;
use tcpip::{Instant, ListenOptions, Local, TcpOptions, TcpStream};
use tcpip_sim::{Peer, Script, now};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
/// The payload of a segment on these connections.
const MSS: u32 = 1000;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Reno without pacing: its window is easy to tell.
fn reno() -> TcpOptions {
    TcpOptions { congestion: Algorithm::Reno, pacing: false, ..TcpOptions::default() }
}

/// A connection the peer has opened, with a round trip of 100 ms, segments of 1000 bytes,
/// and a peer that reports what it has received if `sack` says so.
struct Flow {
    script: Script,
    peer: Peer,
    stream: TcpStream,
    /// The sequence number of the first byte of data of the stack.
    base: u32,
    /// When the handshake was done.
    start: Instant,
}

impl Flow {
    fn new(sack: bool, timestamps: bool, options: TcpOptions) -> Flow {
        let mut script = Script::new();
        let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection: options, ..ListenOptions::default() }).unwrap();
        let mut peer = Peer::v4(80);
        peer.mss = Some(MSS as u16 + if timestamps { 12 } else { 0 });
        peer.sack = sack;
        peer.timestamps = timestamps;
        peer.send(&mut script, SYN, b"");
        let answer = peer.expect(&mut script);
        assert_eq!(answer.flags, SYN | ACK);
        script.sleep(ms(100));
        peer.send(&mut script, ACK, b"");
        let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
        script.listeners.push(listener);
        script.expect_nothing();
        let info = stream.info();
        assert_eq!((info.mss, info.smoothed_rtt, info.rto), (MSS, Some(ms(100)), ms(300)));
        let (base, start) = (peer.ack, script.now());
        Flow { script, peer, stream, base, start }
    }

    /// Writes `segments` segments' worth of data.
    fn write(&mut self, segments: usize) {
        self.script.write(&self.stream, &vec![7u8; segments * MSS as usize]);
    }

    /// The segments with data the stack has sent since the script last looked: where each
    /// starts in the stream of the stack, in segments, and how long it is.
    fn sent(&mut self) -> Vec<(u32, usize)> {
        let mut segments = Vec::new();
        while self.script.next_sent_pending() {
            let segment = self.peer.expect(&mut self.script);
            assert!(!segment.data.is_empty(), "{segment:?}");
            let offset = segment.seq.wrapping_sub(self.base);
            assert_eq!(offset % MSS, 0);
            segments.push((offset / MSS, segment.data.len()));
        }
        segments
    }

    /// The numbers of the full segments the stack has sent since the script last looked.
    fn sent_numbers(&mut self) -> Vec<u32> {
        self.sent().into_iter().map(|(number, len)| if len == MSS as usize { number } else { panic!("a segment of {len} bytes") }).collect()
    }

    /// The peer acknowledges the first `acked` segments, and reports the stretches of
    /// segments `blocks` as received beyond them; a block that lies before what is
    /// acknowledged reports a duplicate.
    fn ack(&mut self, acked: u32, blocks: &[(u32, u32)]) {
        let mut segment = self.peer.segment(&self.script, ACK, b"");
        segment.ack = self.base.wrapping_add(acked * MSS);
        for (index, (left, right)) in blocks.iter().enumerate() {
            segment.options.sack[index] = (self.base.wrapping_add(left * MSS), self.base.wrapping_add(right * MSS));
            segment.options.sack_count = index as u8 + 1;
        }
        self.script.inject(&segment.build());
    }

    /// Moves time on to `millis` milliseconds after the handshake.
    fn at(&mut self, millis: u64) {
        self.script.run_until(self.start + ms(millis));
    }

    /// The segments the stack sends between now and `millis` milliseconds after the
    /// handshake, each with the millisecond it went out in.
    fn sent_until(&mut self, millis: u64) -> Vec<(u64, u32)> {
        self.at(millis);
        let mut segments = Vec::new();
        while let Some((at, sent)) = self.script.next_sent() {
            let parsed = sent.parse();
            let tcpip_sim::packet::Transport::Tcp(segment) = parsed.transport else { panic!("{parsed:?}") };
            assert_eq!(segment.data.len(), MSS as usize, "{segment:?}");
            segments.push((at.since(self.start).as_millis() as u64, segment.seq.wrapping_sub(self.base) / MSS));
        }
        segments
    }
}

// RACK: what was sent before something that has arrived, and has had its time, is lost.

#[test]
fn three_reports_of_later_data_send_what_is_missing_again_at_once() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    assert_eq!(flow.sent_numbers(), (0..10).collect::<Vec<_>>(), "the initial window");
    flow.at(100);
    // The first segment is lost; the second and the third arrive.
    flow.ack(0, &[(1, 2)]);
    flow.ack(0, &[(1, 3)]);
    assert_eq!(flow.sent(), [], "two reports may be of data that overtook the first segment");
    assert_eq!(flow.stream.info().recoveries, 0);
    flow.ack(0, &[(1, 4)]);
    assert_eq!(flow.sent_numbers(), [0], "the third report: the first segment goes again");
    let info = flow.stream.info();
    assert_eq!((info.recoveries, info.bytes_lost, info.bytes_retransmitted, info.timeouts), (1, 1000, 1000, 0));
    // Half of what was outstanding: the new size of the window.
    assert_eq!(info.slow_start_threshold, 5000);
    // The window comes down as data is delivered: nothing more is lost, nothing more goes.
    for right in 5..=10 {
        flow.ack(0, &[(1, right)]);
    }
    assert_eq!(flow.sent(), []);
    assert_eq!(flow.stream.info().in_flight, 1000, "the copy of the first segment");
    flow.ack(10, &[]);
    let info = flow.stream.info();
    assert_eq!((info.congestion_window, info.slow_start_threshold, info.in_flight, info.bytes_acked), (5000, 5000, 0, 10_000));
    assert_eq!((info.recoveries, info.spurious_recoveries, info.bytes_retransmitted), (1, 0, 1000));
}

#[test]
fn one_report_of_later_data_gives_the_missing_segment_a_quarter_of_a_round_trip() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    flow.ack(0, &[(1, 2)]);
    assert_eq!(flow.sent(), []);
    // The round trip of the segment that arrived, and a quarter of the smallest round trip
    // on top: 125 ms after the first segment was sent.
    assert_eq!(flow.sent_until(124), []);
    assert_eq!(flow.sent_until(125), [(125, 0)]);
    assert_eq!(flow.stream.info().recoveries, 1);
    // The timeout for the copy counts from when it was sent.
    assert_eq!(flow.sent_until(424), []);
    assert_eq!(flow.sent_until(425), [(425, 0)]);
    assert_eq!(flow.stream.info().timeouts, 1);
}

#[test]
fn a_repair_that_the_timer_begins_sends_one_segment_again_at_first() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    // The fourth segment arrives, the three before it do not.
    flow.ack(0, &[(3, 4)]);
    assert_eq!(flow.sent(), []);
    // When their time is up they count as lost, with no acknowledgment to say what was
    // delivered: the reduction begins with the first of them, as one would after an
    // acknowledgment that delivered a packet.
    assert_eq!(flow.sent_until(125), [(125, 0)]);
    let info = flow.stream.info();
    assert_eq!((info.recoveries, info.bytes_lost, info.slow_start_threshold), (1, 3000, 5000));
    // What is delivered from then on lets the others go: in proportion while more is in
    // flight than the new window, and as much as is delivered once less is (RFC 9937).
    flow.at(130);
    for right in 5..=6 {
        flow.ack(0, &[(3, right)]);
    }
    assert_eq!(flow.sent(), []);
    flow.ack(0, &[(3, 7)]);
    assert_eq!(flow.sent_numbers(), [1]);
}

#[test]
fn data_that_arrives_late_widens_the_time_given_to_later_reports() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(3);
    flow.sent();
    flow.at(100);
    // The second segment overtakes the first, which arrives ten milliseconds later.
    flow.ack(0, &[(1, 2)]);
    flow.at(110);
    flow.ack(3, &[]);
    let info = flow.stream.info();
    assert_eq!((info.reordering, info.recoveries, info.bytes_retransmitted), (2000, 0, 0));
    // From now on three reports do not send anything again at once: the missing segment
    // has a quarter of the smallest round trip to arrive.
    flow.write(10);
    assert_eq!(flow.sent_numbers(), (3..13).collect::<Vec<_>>());
    flow.at(210);
    flow.ack(3, &[(4, 5)]);
    flow.ack(3, &[(4, 6)]);
    flow.ack(3, &[(4, 7)]);
    assert_eq!(flow.sent(), []);
    assert_eq!(flow.sent_until(234), []);
    assert_eq!(flow.sent_until(235), [(235, 3)]);
}

#[test]
fn reports_of_later_data_let_new_data_out() {
    // Limited transmit (RFC 3042): what the peer reports has left the network.
    let mut flow = Flow::new(true, false, reno());
    flow.write(12);
    assert_eq!(flow.sent_numbers().len(), 10);
    flow.at(100);
    flow.ack(0, &[(1, 2)]);
    assert_eq!(flow.sent_numbers(), [10]);
    flow.ack(0, &[(1, 3)]);
    assert_eq!(flow.sent_numbers(), [11]);
}

// TLP: a flight whose end is lost draws no reports; a probe does.

#[test]
fn the_end_of_a_flight_is_probed_after_two_round_trips() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(3);
    flow.sent();
    // Nothing comes back. Two round trips and two milliseconds after the last segment the
    // last one goes again.
    assert_eq!(flow.sent_until(201), []);
    assert_eq!(flow.sent_until(202), [(202, 2)]);
    assert_eq!(flow.stream.info().timeouts, 0);
    // The answer to the probe reports the last segment: the two before it were sent long
    // enough before and are lost.
    flow.at(302);
    flow.ack(0, &[(2, 3)]);
    // One segment was delivered: one goes out (RFC 9937, the conservative bound).
    assert_eq!(flow.sent_numbers(), [0]);
    let info = flow.stream.info();
    assert_eq!((info.recoveries, info.bytes_lost), (1, 2000));
    flow.at(402);
    flow.ack(1, &[(2, 3)]);
    assert_eq!(flow.sent_numbers(), [1]);
    flow.at(502);
    flow.ack(3, &[]);
    assert_eq!(flow.stream.info().in_flight, 0);
}

#[test]
fn a_probe_is_new_data_when_there_is_some() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(12);
    assert_eq!(flow.sent_numbers().len(), 10, "the window holds two segments back");
    // The probe goes out beyond the window.
    assert_eq!(flow.sent_until(202), [(202, 10)]);
    // After a probe the timer is the retransmission timeout: one probe, not a series.
    assert_eq!(flow.sent_until(501), []);
    assert_eq!(flow.sent_until(502), [(502, 0)]);
    assert_eq!(flow.stream.info().timeouts, 1);
}

#[test]
fn a_probe_for_a_single_segment_waits_for_a_delayed_acknowledgment() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(1);
    flow.sent();
    // Two round trips and the 200 ms a peer may hold its acknowledgment back; the timeout
    // of 300 ms comes first, and the probe goes out then.
    assert_eq!(flow.sent_until(299), []);
    assert_eq!(flow.sent_until(300), [(300, 0)]);
    assert_eq!(flow.stream.info().timeouts, 0);
    // Then the timeout, counted from the probe.
    assert_eq!(flow.sent_until(599), []);
    assert_eq!(flow.sent_until(600), [(600, 0)]);
    assert_eq!(flow.stream.info().timeouts, 1);
}

#[test]
fn a_loss_that_the_probe_repaired_reduces_the_window_once() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(3);
    flow.sent();
    flow.at(100);
    flow.ack(2, &[]);
    // The third segment is lost. One segment in flight: the probe would wait two round
    // trips and 200 ms from the acknowledgment, and goes out when the timeout is due, 300 ms
    // after it.
    assert_eq!(flow.sent_until(399), []);
    assert_eq!(flow.sent_until(400), [(400, 2)]);
    flow.at(600);
    flow.ack(3, &[]);
    assert_eq!(flow.stream.info().slow_start_threshold, u32::MAX, "it may yet turn out that both copies arrived");
    // The next acknowledgment goes beyond the probe and says nothing of a duplicate: the
    // probe has repaired a loss.
    flow.write(1);
    flow.sent();
    flow.at(700);
    flow.ack(4, &[]);
    let info = flow.stream.info();
    assert!(info.slow_start_threshold < 10_000 && info.congestion_window == info.slow_start_threshold, "{info:?}");
    assert_eq!((info.recoveries, info.bytes_lost), (0, 0));
}

#[test]
fn a_probe_that_arrives_twice_reduces_nothing() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(3);
    flow.sent();
    flow.at(100);
    flow.ack(2, &[]);
    assert_eq!(flow.sent_until(400), [(400, 2)]);
    // The acknowledgment of the third segment was only late: the peer reports the probe as
    // a duplicate.
    flow.at(510);
    flow.ack(3, &[]);
    flow.at(600);
    flow.ack(3, &[(2, 3)]);
    flow.write(1);
    flow.sent();
    flow.at(700);
    flow.ack(4, &[]);
    let info = flow.stream.info();
    assert_eq!((info.slow_start_threshold, info.duplicates_reported), (u32::MAX, 1));
    assert!(info.congestion_window >= 10_000);
}

#[test]
fn a_probe_that_a_peer_without_duplicate_reports_got_twice_reduces_nothing() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(3);
    flow.sent();
    flow.at(100);
    flow.ack(2, &[]);
    assert_eq!(flow.sent_until(400), [(400, 2)]);
    // The acknowledgment of the third segment was only late; the copy is answered by an
    // acknowledgment that says nothing new, with nothing outstanding any more.
    flow.at(510);
    flow.ack(3, &[]);
    flow.at(600);
    flow.ack(3, &[]);
    flow.write(1);
    flow.sent();
    flow.at(700);
    flow.ack(4, &[]);
    let info = flow.stream.info();
    assert_eq!(info.slow_start_threshold, u32::MAX, "{info:?}");
    assert!(info.congestion_window >= 10_000);
}

// Reductions that turn out to have been needless.

#[test]
fn a_duplicate_report_that_comes_with_the_acknowledgment_of_what_went_again_undoes_the_repair() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    for right in 2..=4 {
        flow.ack(0, &[(1, right)]);
    }
    assert_eq!(flow.sent_numbers(), [0]);
    assert_eq!(flow.stream.info().slow_start_threshold, 5000);
    // The first segment was only late: one acknowledgment says that it arrived, and that
    // its copy arrived after it.
    flow.at(105);
    flow.ack(4, &[(0, 1)]);
    let info = flow.stream.info();
    assert_eq!((info.spurious_recoveries, info.duplicates_reported, info.slow_start_threshold), (1, 1, u32::MAX));
    assert!(info.congestion_window >= 10_000, "{info:?}");
}

#[test]
fn a_repair_that_a_duplicate_report_shows_to_have_been_needless_is_undone() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    for right in 2..=4 {
        flow.ack(0, &[(1, right)]);
    }
    assert_eq!(flow.sent_numbers(), [0]);
    assert_eq!(flow.stream.info().slow_start_threshold, 5000);
    // The first segment was only late: it arrives, and then its copy does.
    flow.at(105);
    flow.ack(4, &[]);
    flow.at(200);
    flow.ack(4, &[(0, 1)]);
    let info = flow.stream.info();
    assert_eq!((info.spurious_recoveries, info.duplicates_reported, info.slow_start_threshold), (1, 1, u32::MAX));
    assert!(info.congestion_window >= 10_000, "{info:?}");
    assert_eq!(flow.sent(), []);
}

#[test]
fn a_repair_that_a_timestamp_shows_to_have_been_needless_is_undone() {
    let mut flow = Flow::new(true, true, reno());
    flow.write(10);
    let original = flow.peer.ts_recent;
    flow.sent();
    flow.at(100);
    for right in 2..=4 {
        flow.ack(0, &[(1, right)]);
    }
    assert_eq!(flow.sent_numbers(), [0]);
    assert_ne!(flow.peer.ts_recent, original, "the copy carries a later timestamp");
    // An acknowledgment of everything that echoes the timestamp of the first copies: it
    // was sent before the second copy of the first segment could have arrived.
    flow.at(105);
    let mut all = flow.peer.segment(&flow.script, ACK, b"");
    all.ack = flow.base.wrapping_add(10 * MSS);
    all.options.timestamp = Some((flow.peer.timestamp(&flow.script), original));
    flow.script.inject(&all.build());
    let info = flow.stream.info();
    assert_eq!((info.spurious_recoveries, info.slow_start_threshold, info.in_flight), (1, u32::MAX, 0));
    assert!(info.congestion_window >= 10_000, "{info:?}");
}

// Timeouts.

#[test]
fn a_timeout_sends_the_first_segment_and_spares_what_was_sent_lately() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(2);
    flow.sent();
    flow.at(100);
    flow.ack(1, &[]);
    // The second segment is lost, and so is the probe for it, at 400 ms. More data is
    // written just before the timeout.
    assert_eq!(flow.sent_until(400), [(400, 1)]);
    flow.at(690);
    flow.write(3);
    assert_eq!(flow.sent_numbers(), [2, 3, 4]);
    assert_eq!(flow.sent_until(699), []);
    // The timeout, 300 ms after the probe: only the segment that has waited goes again.
    assert_eq!(flow.sent_until(700), [(700, 1)]);
    let info = flow.stream.info();
    assert_eq!((info.timeouts, info.bytes_lost, info.in_flight), (1, 1000, 4000));
}

#[test]
fn a_peer_that_throws_away_what_it_reported_gets_it_again() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(4);
    flow.sent();
    flow.at(100);
    flow.ack(0, &[(1, 4)]);
    assert_eq!(flow.sent_numbers(), [0], "three segments reported: the first is lost");
    flow.at(200);
    // The peer acknowledges the first segment only, as if it had never had the others,
    // and reports nothing any more.
    flow.ack(1, &[]);
    assert_eq!(flow.sent(), []);
    // When the timer runs out, what the peer had reported is the first that is
    // outstanding: its reports are forgotten (RFC 2018, section 8).
    flow.at(700);
    assert_eq!(flow.sent_numbers(), [1]);
    assert_eq!(flow.stream.info().timeouts, 1);
    flow.ack(2, &[]);
    assert_eq!(flow.sent_numbers(), [2, 3]);
}

#[test]
fn a_timeout_that_was_needless_sends_nothing_again_but_the_first_segment() {
    // F-RTO (RFC 5682), on a connection without SACK. Ten segments are sent; their
    // acknowledgments are late.
    let mut flow = Flow::new(false, false, reno());
    flow.write(12);
    assert_eq!(flow.sent_numbers().len(), 10);
    assert_eq!(flow.sent_until(300), [(300, 0)], "the timeout");
    let info = flow.stream.info();
    assert_eq!((info.timeouts, info.congestion_window, info.slow_start_threshold), (1, 1000, 5000));
    // The acknowledgment of the first segment: new data goes out, two segments of it.
    flow.at(350);
    flow.ack(1, &[]);
    assert_eq!(flow.sent_numbers(), [10, 11]);
    // The acknowledgment of the second, which was never sent again: the timeout was not
    // needed. The window is what it was.
    flow.ack(2, &[]);
    assert_eq!(flow.sent(), []);
    let info = flow.stream.info();
    assert_eq!((info.spurious_recoveries, info.slow_start_threshold, info.bytes_retransmitted), (1, u32::MAX, 1000));
    assert!(info.congestion_window >= 10_000, "{info:?}");
    flow.ack(12, &[]);
    assert_eq!(flow.sent(), []);
    assert_eq!(flow.stream.info().in_flight, 0);
}

#[test]
fn a_timeout_that_was_needed_goes_on_to_send_the_rest_again() {
    let mut flow = Flow::new(false, false, reno());
    flow.write(12);
    flow.sent();
    assert_eq!(flow.sent_until(300), [(300, 0)]);
    flow.at(400);
    flow.ack(1, &[]);
    assert_eq!(flow.sent_numbers(), [10, 11]);
    // A duplicate acknowledgment answers the new data: the segments before it are lost.
    flow.at(500);
    flow.ack(1, &[]);
    assert_eq!(flow.sent_numbers(), [1]);
    assert_eq!(flow.stream.info().spurious_recoveries, 0);
    // From here on the window opens as in slow start: a segment more for every segment
    // that is acknowledged.
    flow.ack(2, &[]);
    assert_eq!(flow.sent_numbers(), [2]);
    assert_eq!(flow.stream.info().congestion_window, 3000);
}

#[test]
fn a_timeout_with_nothing_new_to_send_sends_the_rest_again() {
    let mut flow = Flow::new(false, false, reno());
    flow.write(5);
    flow.sent();
    assert_eq!(flow.sent_until(300), [(300, 0)]);
    flow.at(400);
    flow.ack(1, &[]);
    assert_eq!(flow.sent_numbers(), [1, 2]);
}

// Without SACK: duplicate acknowledgments (RFC 6582).

#[test]
fn three_duplicate_acknowledgments_send_the_missing_segment_again() {
    let mut flow = Flow::new(false, false, reno());
    flow.write(12);
    assert_eq!(flow.sent_numbers().len(), 10);
    flow.at(100);
    // Each of the first two lets a new segment out (RFC 3042).
    flow.ack(0, &[]);
    assert_eq!(flow.sent_numbers(), [10]);
    flow.ack(0, &[]);
    assert_eq!(flow.sent_numbers(), [11]);
    flow.ack(0, &[]);
    assert_eq!(flow.sent_numbers(), [0]);
    let info = flow.stream.info();
    assert_eq!((info.recoveries, info.slow_start_threshold), (1, 5000));
    // More duplicates: the other segments arrive. Nothing more is taken to be lost.
    for _ in 0..8 {
        flow.ack(0, &[]);
    }
    assert_eq!(flow.sent(), []);
    flow.at(200);
    flow.ack(12, &[]);
    let info = flow.stream.info();
    assert_eq!((info.congestion_window, info.in_flight, info.bytes_retransmitted), (5000, 0, 1000));
    // Duplicates of the last acknowledgment are echoes of the repair: they start no new
    // one (RFC 6582, section 3.2, step 2).
    flow.write(4);
    flow.sent();
    for _ in 0..3 {
        flow.ack(12, &[]);
    }
    assert_eq!(flow.sent(), []);
    assert_eq!(flow.stream.info().recoveries, 1);
}

#[test]
fn an_acknowledgment_that_stops_short_sends_the_next_hole_again() {
    let mut flow = Flow::new(false, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    // The first and the sixth segment are lost.
    for _ in 0..3 {
        flow.ack(0, &[]);
    }
    assert_eq!(flow.sent_numbers(), [0]);
    for _ in 0..5 {
        flow.ack(0, &[]);
    }
    assert_eq!(flow.sent(), []);
    flow.at(200);
    flow.ack(5, &[]);
    assert_eq!(flow.sent_numbers(), [5], "a partial acknowledgment");
    assert_eq!(flow.stream.info().recoveries, 1, "the same repair");
    flow.at(300);
    flow.ack(10, &[]);
    assert_eq!((flow.sent(), flow.stream.info().in_flight), (vec![], 0));
}

// The window.

#[test]
fn a_connection_whose_syn_was_lost_starts_with_one_segment() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), reno()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    peer.mss = Some(MSS as u16);
    assert_eq!(peer.expect(&mut script).flags, SYN);
    script.sleep(ms(1000));
    peer.take(&mut script);
    let info = stream.info();
    assert_eq!((info.congestion_window, info.slow_start_threshold, info.timeouts), (1000, 5000, 1));
    script.write(&stream, &[1u8; 3000]);
    assert_eq!(peer.expect(&mut script).data.len(), 1000);
    script.expect_nothing();
    // Whatever the algorithm.
    for congestion in [Algorithm::Cubic, Algorithm::Bbr] {
        let mut script = Script::new();
        let options = TcpOptions { congestion: congestion.clone(), pacing: false, ..TcpOptions::default() };
        let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), options).into_stream().unwrap();
        script.collect();
        let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
        peer.mss = Some(MSS as u16);
        assert_eq!(peer.expect(&mut script).flags, SYN);
        script.sleep(ms(1000));
        peer.take(&mut script);
        assert_eq!(stream.info().congestion_window, 1000, "{congestion:?}");
        script.write(&stream, &[1u8; 3000]);
        assert_eq!(peer.expect(&mut script).data.len(), 1000, "{congestion:?}");
        script.expect_nothing();
    }
}

#[test]
fn a_window_that_is_not_used_shrinks_after_five_minutes() {
    let mut flow = Flow::new(true, false, reno());
    flow.write(10);
    flow.sent();
    flow.at(100);
    flow.ack(10, &[]);
    assert_eq!(flow.stream.info().congestion_window, 20_000);
    // Four minutes of silence: the window is as it was (RFC 7661).
    flow.at(240_000);
    flow.write(16);
    assert_eq!(flow.sent_numbers().len(), 16);
    flow.at(240_100);
    flow.ack(26, &[]);
    let window = flow.stream.info().congestion_window;
    assert!(window >= 20_000);
    // Eleven minutes: halved twice, but not below the window a connection starts with.
    flow.at(240_100 + 660_000);
    flow.write(16);
    assert_eq!(flow.sent_numbers().len(), 10);
    assert_eq!(flow.stream.info().congestion_window, (window / 4).max(10_000));
}

// The congestion controls.

/// A congestion control of an application's own: a window that never changes.
struct Fixed(u32);

impl Congestion for Fixed {
    fn on_sent(&mut self, _now: Instant, _bytes: u32, _sender: &Sender) {}
    fn on_ack(&mut self, _now: Instant, _sample: &RateSample, _sender: &Sender) {}
    fn on_congestion(&mut self, _now: Instant, _event: CongestionEvent, _sender: &Sender) {}
    fn on_recovered(&mut self, _now: Instant, _undone: bool) {}
    fn on_idle(&mut self, _now: Instant, _idle: Duration) {}

    fn window(&self) -> u32 {
        self.0
    }

    fn slow_start_threshold(&self) -> u32 {
        u32::MAX
    }

    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    fn name(&self) -> &'static str {
        "fixed"
    }
}

/// A congestion control of a fixed window that notes the round trips it is told of.
struct Noted {
    window: u32,
    rtts: Arc<Mutex<Vec<Duration>>>,
}

impl Congestion for Noted {
    fn on_sent(&mut self, _now: Instant, _bytes: u32, _sender: &Sender) {}
    fn on_ack(&mut self, _now: Instant, sample: &RateSample, _sender: &Sender) {
        self.rtts.lock().unwrap().extend(sample.rtt);
    }
    fn on_congestion(&mut self, _now: Instant, _event: CongestionEvent, _sender: &Sender) {}
    fn on_recovered(&mut self, _now: Instant, _undone: bool) {}
    fn on_idle(&mut self, _now: Instant, _idle: Duration) {}

    fn window(&self) -> u32 {
        self.window
    }

    fn slow_start_threshold(&self) -> u32 {
        u32::MAX
    }

    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    fn name(&self) -> &'static str {
        "noted"
    }
}

#[test]
fn the_congestion_control_is_told_of_no_round_trip_that_took_no_time() {
    let rtts = Arc::new(Mutex::new(Vec::new()));
    let noted = rtts.clone();
    let algorithm = Algorithm::Other(Arc::new(move |mss| Box::new(Noted { window: 10 * mss, rtts: noted.clone() })));
    let mut flow = Flow::new(false, true, TcpOptions { congestion: algorithm, pacing: false, ..TcpOptions::default() });
    rtts.lock().unwrap().clear();
    // A segment that is acknowledged at the moment it was sent: the clock tells no time.
    flow.write(1);
    flow.sent();
    flow.ack(1, &[]);
    // One that went again after a timeout and is acknowledged at once: only the timestamp
    // it echoes measures its round trip, on a clock of milliseconds.
    flow.write(1);
    flow.sent();
    let limit = flow.script.now() + Duration::from_secs(1);
    while !flow.script.next_sent_pending() {
        flow.script.run_next(limit);
    }
    assert_eq!((flow.sent().len(), flow.stream.info().timeouts), (1, 1));
    flow.ack(2, &[]);
    assert_eq!(&rtts.lock().unwrap()[..], [Duration::from_micros(1), ms(1)]);
}

#[test]
fn may_18_the_congestion_control_can_be_chosen() {
    assert_eq!(Flow::new(true, false, TcpOptions::default()).stream.info().congestion, "cubic");
    for (algorithm, name) in [(Algorithm::Reno, "reno"), (Algorithm::Cubic, "cubic"), (Algorithm::Bbr, "bbr")] {
        let mut flow = Flow::new(true, false, TcpOptions { congestion: algorithm, pacing: false, ..TcpOptions::default() });
        assert_eq!(flow.stream.info().congestion, name);
        // Each of them starts with the same window and lets data flow.
        flow.write(12);
        assert_eq!(flow.sent_numbers().len(), 10, "{name}");
        flow.at(100);
        flow.ack(10, &[]);
        assert_eq!(flow.sent_numbers(), [10, 11], "{name}");
    }
    // One of the application's own.
    let fixed = Algorithm::Other(Arc::new(|mss| Box::new(Fixed(3 * mss))));
    let mut flow = Flow::new(true, false, TcpOptions { congestion: fixed, pacing: false, ..TcpOptions::default() });
    assert_eq!(flow.stream.info().congestion, "fixed");
    flow.write(8);
    assert_eq!(flow.sent_numbers(), [0, 1, 2]);
    flow.at(100);
    flow.ack(2, &[]);
    assert_eq!(flow.sent_numbers(), [3, 4]);
    assert_eq!(flow.stream.info().congestion_window, 3000);
}

#[test]
fn cubic_takes_three_tenths_off_its_window_and_a_timeout_sets_it_back_to_one_segment() {
    let mut flow = Flow::new(true, false, TcpOptions { pacing: false, ..TcpOptions::default() });
    flow.write(10);
    flow.sent();
    flow.at(100);
    for right in 2..=4 {
        flow.ack(0, &[(1, right)]);
    }
    assert_eq!(flow.sent_numbers(), [0]);
    assert_eq!(flow.stream.info().slow_start_threshold, 7000, "seven tenths of what was outstanding (RFC 9438, section 4.6)");
    for right in 5..=10 {
        flow.ack(0, &[(1, right)]);
    }
    flow.at(200);
    flow.ack(10, &[]);
    let info = flow.stream.info();
    assert_eq!((info.in_flight, info.recoveries), (0, 1));
    // The repair ends at the threshold, and the last acknowledgment takes the window a
    // first step up its curve.
    assert!((7000..7200).contains(&info.congestion_window), "{info:?}");
    // Nothing comes back for what is sent next: the probe, then the timeout.
    flow.write(7);
    assert_eq!(flow.sent_numbers().len(), 7);
    flow.at(1500);
    let info = flow.stream.info();
    // Seven tenths again, of the window the timeout found; timeouts that follow it on the
    // same data leave the threshold where it is.
    assert!(info.timeouts >= 1 && (4900..5040).contains(&info.slow_start_threshold), "{info:?}");
    assert!(info.bytes_retransmitted >= 2000 && info.congestion_window <= 2000, "{info:?}");
}

#[test]
fn bbr_sets_the_pace_and_the_window_from_what_is_delivered() {
    let mut flow = Flow::new(true, false, TcpOptions { congestion: Algorithm::Bbr, ..TcpOptions::default() });
    // Before any data has been delivered: the initial window in a round trip, at the gain
    // of startup, 2.77.
    let start = flow.stream.info().pacing_rate.unwrap();
    assert!((276_000..=278_000).contains(&start), "{start}");
    flow.write(16);
    assert_eq!(flow.sent_numbers().len(), 10);
    // The first window is acknowledged, a segment every millisecond.
    for acked in 1..=10 {
        flow.at(100 + u64::from(acked));
        flow.ack(acked, &[]);
    }
    let info = flow.stream.info();
    // Ten segments in the 110 ms since they were sent: the rate of the path as far as it is
    // known. In startup the pace does not come down to it.
    let rate = info.delivery_rate.unwrap();
    assert!((85_000..=100_000).contains(&rate), "{rate}");
    assert_eq!(info.pacing_rate, Some(start));
    // The window has grown by what was delivered, and there is no threshold to it.
    assert_eq!((info.congestion_window, info.slow_start_threshold), (20_000, u32::MAX));
    assert_eq!(flow.sent_until(200).len(), 6, "the rest of what was written went out, paced");
}

// Pacing.

#[test]
fn a_paced_connection_spreads_what_it_sends_over_the_round_trip() {
    let mut flow = Flow::new(true, false, TcpOptions { congestion: Algorithm::Reno, ..TcpOptions::default() });
    flow.write(16);
    assert_eq!(flow.sent_numbers(), (0..10).collect::<Vec<_>>(), "a connection with nothing on its way sends its first window at once");
    assert_eq!(flow.stream.info().pacing_rate, Some(200_000), "twice the window in a round trip");
    flow.at(100);
    // Four segments acknowledged in slow start make room for eight; the pace lets two out
    // at a time, a millisecond's worth of the rate being less than two segments.
    flow.ack(4, &[]);
    assert_eq!(flow.sent_numbers(), [10, 11]);
    assert_eq!(flow.stream.info().pacing_rate, Some(280_000));
    // Two segments take a little more than seven milliseconds at this rate. The first two
    // went out after a pause, which is made up for by half of that time.
    assert_eq!(flow.sent_until(103), []);
    assert_eq!(flow.sent_until(104), [(104, 12), (104, 13)]);
    assert_eq!(flow.sent_until(110), []);
    assert_eq!(flow.sent_until(111), [(111, 14), (111, 15)]);
    // Without pacing everything the window allows goes at once.
    let mut flow = Flow::new(true, false, reno());
    flow.write(16);
    flow.sent();
    flow.at(100);
    flow.ack(4, &[]);
    assert_eq!(flow.sent_numbers(), (10..16).collect::<Vec<_>>());
    assert_eq!(flow.stream.info().pacing_rate, None);
}
