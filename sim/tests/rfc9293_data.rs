//! RFC 9293, appendix B: the requirements on sending and acknowledging data, on windows and
//! their probes, on retransmission and on connections that fail. Every test is named after
//! the requirement it checks.

use std::time::Duration;

use tcpip::tcp::{Algorithm, Keepalive, State};
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, ListenOptions, Received, TcpOptions, TcpStream};
use tcpip_sim::packet::Segment;
use tcpip_sim::{Peer, Script};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const RST: Flags = Flags::RST;
const PSH: Flags = Flags::PSH;
const URG: Flags = Flags::URG;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// An established connection whose options are `options`.
fn established_with(options: TcpOptions) -> (Script, Peer, TcpStream) {
    Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |_| {})
}

/// Everything the stack has sent on the connection since the script last looked.
fn sent(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        segments.push(peer.expect(script));
    }
    segments
}

/// Uses up the acknowledgments that a new connection sends at once, one for every segment.
fn past_quick_acks(script: &mut Script, peer: &mut Peer, stream: &TcpStream) {
    for _ in 0..16 {
        peer.send(script, ACK | PSH, b"x");
        assert_eq!(peer.expect(script).ack, peer.seq);
    }
    assert_eq!(script.read(stream).len(), 16);
    script.expect_nothing();
}

// Windows.

#[test]
fn must_1_the_window_is_an_unsigned_number() {
    // A window field with its top bit set is a large window.
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.window = 0xffff);
    assert_eq!(stream.info().peer_window, 65_535);
    script.write(&stream, &[1u8; 14_600]);
    assert_eq!(sent(&mut script, &mut peer).len(), 10);
}

#[test]
fn rec_1_the_window_is_a_32_bit_number() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.wscale = Some(14));
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().peer_window, 65_535 << 14);
}

#[test]
fn shld_14_the_window_is_not_shrunk_from_the_right() {
    let (mut script, mut peer, _stream) = Script::established();
    let mut edge = 0u32;
    // Nobody reads: the window closes from the left only.
    for _ in 0..60 {
        peer.send(&mut script, ACK, &[5u8; 1460]);
        for ack in sent(&mut script, &mut peer) {
            let right = ack.ack.wrapping_add(u32::from(ack.window));
            assert!(right >= edge, "the right edge went back from {edge} to {right}");
            edge = right;
        }
    }
    assert!(edge > 1001);
}

#[test]
fn must_34_a_window_that_shrinks_does_no_harm() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[1u8; 2920]);
    assert_eq!(sent(&mut script, &mut peer).len(), 2);
    // The peer takes the first segment and takes back most of the window: the second segment
    // now lies beyond its right edge.
    peer.ack -= 1460;
    peer.window = 100;
    peer.send(&mut script, ACK, b"");
    let info = stream.info();
    assert_eq!((info.peer_window, info.in_flight, info.state), (100, 1460, State::Established));
    script.expect_nothing();
}

#[test]
fn shld_15_no_new_data_is_sent_into_a_window_that_shrank() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[1u8; 2920]);
    sent(&mut script, &mut peer);
    peer.ack -= 1460;
    peer.window = 100;
    peer.send(&mut script, ACK, b"");
    script.write(&stream, b"new data");
    script.expect_nothing();
}

#[test]
fn shld_16_old_data_is_sent_again_within_a_window_that_shrank() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[1u8; 2920]);
    sent(&mut script, &mut peer);
    peer.ack -= 1460;
    peer.window = 100;
    peer.send(&mut script, ACK, b"");
    script.sleep(ms(200));
    let expected = peer.ack;
    let again = sent(&mut script, &mut peer);
    assert_eq!(again.len(), 1);
    assert_eq!((again[0].seq, again[0].data.len()), (expected, 100), "what fits the window goes again");
}

#[test]
fn shld_17_data_beyond_the_window_does_not_time_the_connection_out() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[1u8; 2920]);
    sent(&mut script, &mut peer);
    // The peer takes the first segment and closes its window on the second.
    peer.ack -= 1460;
    peer.window = 0;
    peer.send(&mut script, ACK, b"");
    // The second segment goes again and again, and the peer answers each time that its
    // window is closed. That goes on for longer than any unanswered retransmission would.
    for _ in 0..40 {
        script.sleep(secs(60));
        for _ in sent(&mut script, &mut peer) {
            peer.ack -= 1460;
            peer.send(&mut script, ACK, b"");
        }
    }
    assert_eq!(stream.info().state, State::Established);
    assert!(stream.info().timeouts > 15);
    // The window opens and the data gets through.
    peer.window = 65_535;
    peer.send(&mut script, ACK, b"");
    script.sleep(secs(121));
    let last = sent(&mut script, &mut peer).pop().unwrap();
    peer.ack = last.seq + last.data.len() as u32;
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().in_flight, 0);
}

#[test]
fn may_7_the_oldest_data_goes_again_beyond_a_closed_window() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, &[1u8; 1000]);
    sent(&mut script, &mut peer);
    peer.ack -= 1000;
    peer.window = 0;
    peer.send(&mut script, ACK, b"");
    script.sleep(ms(200));
    let again = sent(&mut script, &mut peer);
    assert_eq!((again.len(), again[0].data.len()), (1, 1000));
}

#[test]
fn a_fin_waits_for_a_closed_window() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    sent(&mut script, &mut peer);
    // Everything is taken, and the window closes.
    peer.window = 0;
    peer.send(&mut script, ACK, b"");
    stream.try_shutdown().unwrap();
    script.collect();
    script.expect_nothing();
    // The window is probed; once it opens, the FIN goes.
    script.sleep(ms(200));
    let probe = peer.expect(&mut script);
    assert_eq!((probe.flags, probe.data.len()), (ACK, 0));
    peer.window = 65_535;
    peer.send(&mut script, ACK, b"");
    let fin = peer.expect(&mut script);
    assert_eq!(fin.flags, ACK | Flags::FIN);
    assert_eq!(stream.info().state, State::FinWait1);
}

#[test]
fn a_window_that_stays_closed_ends_the_connection_after_the_user_timeout() {
    let (mut script, mut peer, stream) = closed_window();
    stream.set_user_timeout(Some(secs(30))).unwrap();
    // Every probe is answered: the peer is there, and its window stays closed.
    for _ in 0..60 {
        script.sleep(secs(1));
        for _ in sent(&mut script, &mut peer) {
            peer.send(&mut script, ACK, b"");
        }
    }
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
}

/// A connection whose peer has closed its window while the stack has data to send.
fn closed_window() -> (Script, Peer, TcpStream) {
    let (mut script, mut peer, stream) = Script::established();
    peer.window = 0;
    peer.send(&mut script, ACK, b"");
    script.write(&stream, b"data for a closed window");
    script.expect_nothing();
    (script, peer, stream)
}

#[test]
fn must_36_a_closed_window_is_probed() {
    let (mut script, mut peer, stream) = closed_window();
    script.sleep(secs(1));
    let probes = sent(&mut script, &mut peer);
    assert!(!probes.is_empty());
    // The window opens in answer to a probe.
    peer.window = 65_535;
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).data, b"data for a closed window");
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn must_35_probes_are_segments_the_peer_has_to_answer() {
    let (mut script, mut peer, _stream) = closed_window();
    script.sleep(ms(200));
    let probe = peer.expect(&mut script);
    // One byte before what the peer expects, and no data: the peer answers with an
    // acknowledgment that says how far its window is open.
    assert_eq!((probe.flags, probe.seq, probe.data.len()), (ACK, peer.ack.wrapping_sub(1), 0));
    assert_eq!(probe.ack, peer.seq);
}

#[test]
fn shld_29_the_first_probe_follows_after_a_retransmission_timeout() {
    let (mut script, mut peer, stream) = closed_window();
    let timeout = stream.info().rto;
    assert_eq!(timeout, ms(200));
    script.sleep(timeout - ms(1));
    script.expect_nothing();
    script.sleep(ms(1));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
}

#[test]
fn shld_30_the_time_between_probes_grows_exponentially() {
    let (mut script, mut peer, _stream) = closed_window();
    let mut times = Vec::new();
    let end = tcpip::Instant::from_secs(1000);
    while script.now() < end {
        script.run_next(end);
        // Every probe is answered at once: the window is still closed.
        while let Some((at, _)) = script.next_sent() {
            times.push(at.as_millis());
            peer.send(&mut script, ACK, b"");
        }
    }
    let gaps: Vec<u64> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(times[0], 200);
    assert_eq!(&gaps[..9], &[400, 800, 1600, 3200, 6400, 12_800, 25_600, 51_200, 102_400]);
    assert!(gaps[9..].iter().all(|gap| *gap == 120_000), "{gaps:?}");
}

#[test]
fn must_37_a_window_may_stay_closed_for_ever() {
    let (mut script, mut peer, stream) = closed_window();
    // A day of probes, each answered with a closed window.
    for _ in 0..(24 * 60) {
        script.sleep(secs(60));
        for _ in sent(&mut script, &mut peer) {
            peer.send(&mut script, ACK, b"");
        }
    }
    assert_eq!(stream.info().state, State::Established);
    assert_eq!(script.stack.memory_used(), 24);
}

#[test]
fn probes_that_nobody_answers_end_the_connection() {
    let (mut script, _peer, stream) = closed_window();
    script.sleep(secs(3600));
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn may_8_this_end_may_keep_its_window_closed() {
    let (mut script, mut peer, stream) = full_buffer();
    let filled = peer.seq - 1001;
    // The peer probes for an hour and is told every time that the window is closed.
    for _ in 0..60 {
        script.sleep(secs(60));
        let mut probe = peer.segment(&script, ACK, b"");
        probe.seq = peer.seq.wrapping_sub(1);
        script.inject(&probe.build());
        let answer = peer.expect(&mut script);
        assert_eq!((answer.ack, answer.window), (peer.seq, 0));
    }
    // A probe with a byte of data: the byte is taken while the buffer has memory for it, and
    // the window stays closed.
    peer.send(&mut script, ACK, b"!");
    let answer = peer.expect(&mut script);
    assert_eq!((answer.ack, answer.window), (peer.seq, 0));
    assert_eq!(script.read(&stream).len(), filled as usize + 1);
}

/// A connection with a receive buffer of 4096 bytes that the peer has filled: the window the
/// stack tells of is closed.
fn full_buffer() -> (Script, Peer, TcpStream) {
    let options = TcpOptions { receive_buffer: (4096, 4096), ..TcpOptions::default() };
    let (mut script, mut peer, stream) = established_with(options);
    let mut window = 512;
    while window > 0 {
        peer.send(&mut script, ACK, &vec![7u8; window.min(512)]);
        window = usize::from(sent(&mut script, &mut peer).last().expect("every segment is acknowledged").window);
    }
    // The window is closed before the last byte of the buffer is used: what is left is less
    // than the step windows open by.
    let filled = peer.seq - 1001;
    assert!((3000..=4096).contains(&filled), "{filled}");
    (script, peer, stream)
}

#[test]
fn must_66_a_reset_is_taken_with_a_closed_window() {
    let (mut script, mut peer, stream) = full_buffer();
    peer.send(&mut script, RST, b"");
    assert_eq!(stream.info().state, State::Closed);
    assert_eq!(stream.try_recv().err(), Some(Error::ConnectionReset));
}

// Urgent data.

/// Sends data with the urgent flag and returns what the application reads.
fn urgent(pointer: u16, data: &[u8]) -> Vec<u8> {
    let (mut script, mut peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH | URG, data);
    segment.urgent = pointer;
    script.inject(&segment.build());
    peer.seq += data.len() as u32;
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    script.read(&stream)
}

#[test]
fn must_30_the_urgent_pointer_is_taken() {
    // Urgent data is handed over in line, with the rest and in order (RFC 6093).
    assert_eq!(urgent(3, b"urgent and not"), b"urgent and not");
}

#[test]
fn must_62_the_urgent_pointer_points_behind_the_urgent_data() {
    // Wherever the pointer points, nothing is taken out of the stream.
    for pointer in [0, 1, 6, 14, 15, 0xffff] {
        assert_eq!(urgent(pointer, b"urgent and not"), b"urgent and not", "{pointer}");
    }
}

#[test]
fn must_31_urgent_data_may_be_of_any_length() {
    let data = vec![9u8; 1460];
    assert_eq!(urgent(1460, &data), data);
    // Several segments in a row that are all urgent.
    let (mut script, mut peer, stream) = Script::established();
    for round in 0..5u8 {
        let mut segment = peer.segment(&script, ACK | URG, &[round; 1000]);
        segment.urgent = 0xffff;
        script.inject(&segment.build());
        peer.seq += 1000;
    }
    let read = script.read(&stream);
    assert_eq!(read.len(), 5000);
    assert!(read.chunks(1000).enumerate().all(|(round, chunk)| chunk.iter().all(|byte| *byte == round as u8)));
}

#[test]
fn must_32_the_application_gets_urgent_data_as_it_arrives() {
    // There is no signal apart from the data: the stream is readable the moment the segment
    // has arrived, as for any data.
    let (mut script, peer, stream) = Script::established();
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    let mut segment = peer.segment(&script, ACK | URG, b"now");
    segment.urgent = 3;
    script.inject(&segment.build());
    assert_eq!(stream.try_recv().unwrap().unwrap(), &b"now"[..]);
}

#[test]
fn must_33_the_application_learns_how_much_data_waits() {
    let (mut script, peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | URG, b"twelve bytes");
    segment.urgent = 12;
    script.inject(&segment.build());
    assert_eq!(stream.info().receive_queued, 12);
}

#[test]
fn shld_13_the_stack_does_not_send_urgent_data() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    for data in [&b"a"[..], &[7u8; 5000]] {
        script.write(&stream, data);
        for segment in sent(&mut script, &mut peer) {
            assert!(!segment.flags.contains(URG));
        }
    }
}

// Retransmission.

#[test]
fn must_18_a_segment_that_was_sent_again_measures_no_round_trip() {
    let (mut script, mut peer, stream) = Script::established();
    let before = stream.info().smoothed_rtt;
    script.write(&stream, b"data");
    peer.expect(&mut script);
    script.sleep(ms(200));
    assert_eq!(peer.expect(&mut script).data, b"data", "the segment goes again");
    script.sleep(ms(100));
    // The acknowledgment may be for either copy.
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().smoothed_rtt, before);
    // A segment that is sent once measures one.
    script.write(&stream, b"more");
    peer.expect(&mut script);
    script.sleep(ms(50));
    peer.send(&mut script, ACK, b"");
    assert!(stream.info().smoothed_rtt > before);
    assert_eq!(stream.info().min_rtt, before, "the smallest one is still that of the handshake");
}

#[test]
fn must_19_the_timeout_backs_off_and_the_window_starts_over() {
    // The algorithms of RFC 5681 as they stand, which is Reno; the other congestion controls
    // have their scripts in tcp_congestion.rs.
    let (mut script, mut peer, stream) = established_with(TcpOptions { congestion: Algorithm::Reno, ..TcpOptions::default() });
    script.write(&stream, &[3u8; 14_600]);
    let first = sent(&mut script, &mut peer);
    assert_eq!(first.len(), 10, "the initial window is ten segments");
    assert_eq!(stream.info().congestion_window, 14_600);
    // Nothing is acknowledged: the first segment goes again after 200 milliseconds, then
    // after twice as long each time.
    let mut again = Vec::new();
    script.run_until(tcpip::Instant::from_secs(7));
    while let Some((at, packet)) = script.next_sent() {
        let tcpip_sim::packet::Transport::Tcp(segment) = packet.parse().transport else { panic!() };
        assert_eq!(segment.seq, first[0].seq, "only the first segment goes again");
        again.push((at.as_millis(), segment.data.len()));
    }
    // From the third timeout on the size of the packets may be what the path drops: the
    // segment is 1024 bytes long (RFC 4821, section 7.7).
    assert_eq!(again, [(200, 1460), (600, 1460), (1400, 1024), (3000, 1024), (6200, 1024)]);
    let info = stream.info();
    assert_eq!((info.mss, info.congestion_window, info.slow_start_threshold, info.timeouts), (1024, 1024, 7300, 5));
    assert_eq!(info.rto, ms(6400));
    // Slow start: every acknowledgment opens the window by what it acknowledges.
    peer.ack = first[0].seq + 1024;
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().congestion_window, 2048);
    assert_eq!(stream.info().rto, ms(200), "the timeout is back where it was");
    let again = sent(&mut script, &mut peer);
    assert_eq!(again.iter().map(|segment| segment.seq - first[0].seq).collect::<Vec<_>>(), [1024, 2048]);
    peer.ack = first[0].seq + 3 * 1024;
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().congestion_window, 4096);
    assert_eq!(sent(&mut script, &mut peer).len(), 4);
    // Above the threshold the window grows by a segment for every window acknowledged.
    peer.ack = first[0].seq + 7 * 1024;
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().congestion_window, 7300, "slow start ends at the threshold");
    sent(&mut script, &mut peer);
    peer.ack = first[0].seq + 14 * 1024;
    peer.send(&mut script, ACK, b"");
    let window = stream.info().congestion_window;
    assert!((7300..=7300 + 1024).contains(&window), "{window}");
}

#[test]
fn may_4_a_segment_goes_again_with_the_same_identification() {
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"data");
    let first = script.expect();
    script.sleep(ms(200));
    let again = script.expect();
    assert_eq!((first.id, first.dont_fragment), (0, true), "a packet that is never fragmented needs no identification");
    assert_eq!((again.id, again.dont_fragment, &again.payload), (first.id, first.dont_fragment, &first.payload));
}

// Acknowledgments.

#[test]
fn must_58_acknowledgments_are_put_together() {
    let (mut script, mut peer, stream) = Script::established();
    let mut segments = Vec::new();
    for round in 0..6u8 {
        segments.push(peer.segment(&script, ACK, &[round; 1000]).build());
        peer.seq += 1000;
    }
    script.inject_all(segments.iter().map(|segment| Received::borrowed(segment)));
    let acks = sent(&mut script, &mut peer);
    assert_eq!(acks.len(), 1, "one acknowledgment for the six segments of the batch");
    assert_eq!(acks[0].ack, peer.seq);
    assert_eq!(script.read(&stream).len(), 6000);
}

#[test]
fn must_59_everything_that_arrived_is_processed_before_the_acknowledgment() {
    // Segments that arrive together out of order: the one acknowledgment covers them all.
    let (mut script, mut peer, stream) = Script::established();
    let mut segments = Vec::new();
    for round in 0..4u8 {
        segments.push(peer.segment(&script, ACK, &[round; 500]).build());
        peer.seq += 500;
    }
    segments.swap(0, 3);
    segments.swap(1, 2);
    script.inject_all(segments.iter().map(|segment| Received::borrowed(segment)));
    let acks = sent(&mut script, &mut peer);
    assert_eq!((acks.len(), acks[0].ack), (1, peer.seq));
    let read = script.read(&stream);
    assert!(read.chunks(500).enumerate().all(|(round, chunk)| chunk.iter().all(|byte| *byte == round as u8)));
}

#[test]
fn shld_31_segments_out_of_order_are_kept() {
    let (mut script, mut peer, stream) = Script::established();
    let first = peer.segment(&script, ACK, b"first ").build();
    peer.seq += 6;
    peer.send(&mut script, ACK, b"second");
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    script.inject(&first);
    assert_eq!(script.read(&stream), b"first second");
    assert_eq!(script.stack.stats().dropped_total(), 0);
}

#[test]
fn may_13_a_segment_out_of_order_is_acknowledged_at_once() {
    let (mut script, mut peer, stream) = Script::established();
    past_quick_acks(&mut script, &mut peer, &stream);
    let expected = peer.seq;
    peer.seq += 100;
    peer.send(&mut script, ACK, b"behind a gap");
    let ack = peer.expect(&mut script);
    assert_eq!(ack.ack, expected, "the acknowledgment says what is still missing");
    // And so is the segment that fills the gap.
    peer.seq = expected;
    peer.send(&mut script, ACK, &[0u8; 100]);
    assert_eq!(peer.expect(&mut script).ack, expected + 112);
}

#[test]
fn shld_18_acknowledgments_are_delayed() {
    let (mut script, mut peer, stream) = Script::established();
    past_quick_acks(&mut script, &mut peer, &stream);
    peer.send(&mut script, ACK | PSH, b"one segment");
    script.expect_nothing();
    script.sleep(ms(39));
    script.expect_nothing();
    script.sleep(ms(1));
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    // Data that goes the other way carries the acknowledgment with it.
    peer.send(&mut script, ACK | PSH, b"request");
    script.write(&stream, b"response");
    let response = peer.expect(&mut script);
    assert_eq!((response.ack, &response.data[..]), (peer.seq, &b"response"[..]));
    peer.send(&mut script, ACK, b"");
    script.sleep(ms(500));
    script.expect_nothing();
}

#[test]
fn must_40_an_acknowledgment_is_delayed_for_less_than_half_a_second() {
    let (mut script, mut peer, stream) = Script::established();
    past_quick_acks(&mut script, &mut peer, &stream);
    // Segments that follow one another a little faster than the delay make the delay longer:
    // it follows the time between segments. Each second one is acknowledged at once.
    for gap in [0u64, 30, 45, 65, 95, 140, 190, 199] {
        script.sleep(ms(gap));
        peer.send(&mut script, ACK | PSH, b"one segment");
        sent(&mut script, &mut peer);
    }
    // A segment that nothing follows is acknowledged after the longest delay there is.
    script.sleep(ms(199));
    peer.send(&mut script, ACK | PSH, b"the last segment");
    let arrived = script.now();
    script.expect_nothing();
    script.sleep(ms(500));
    let (at, _) = script.next_sent().expect("an acknowledgment within half a second");
    assert_eq!((at - arrived).as_millis(), 200);
    script.expect_nothing();
}

#[test]
fn shld_19_every_second_full_segment_is_acknowledged() {
    let (mut script, mut peer, stream) = Script::established();
    past_quick_acks(&mut script, &mut peer, &stream);
    for _ in 0..5 {
        peer.send(&mut script, ACK, &[1u8; 1460]);
        script.expect_nothing();
        peer.send(&mut script, ACK, &[2u8; 1460]);
        assert_eq!(peer.expect(&mut script).ack, peer.seq);
    }
}

#[test]
fn must_39_the_window_opens_by_a_segment_or_half_the_buffer_at_a_time() {
    let (mut script, mut peer, stream) = full_buffer();
    // The application takes two pieces of 512 bytes. The room that makes is less than a
    // segment and less than half of what the buffer holds: the peer is not told of it.
    for _ in 0..2 {
        assert_eq!(stream.try_recv().unwrap().unwrap().len(), 512);
        script.collect();
        script.expect_nothing();
    }
    // It takes a third: now there is room for a segment, and the window opens.
    assert_eq!(stream.try_recv().unwrap().unwrap().len(), 512);
    script.collect();
    let update = peer.expect(&mut script);
    assert_eq!((update.flags, update.ack), (ACK, peer.seq));
    assert!((1460..=2200).contains(&update.window), "{}", update.window);
    script.expect_nothing();
}

// Sending data.

#[test]
fn must_49_the_time_to_live_can_be_set() {
    let (mut script, _peer, stream) = established_with(TcpOptions { hop_limit: Some(17), ..TcpOptions::default() });
    script.write(&stream, b"data");
    assert_eq!(script.expect().hop_limit, 17);
    stream.set_hop_limit(200).unwrap();
    script.write(&stream, b"more");
    script.sleep(ms(200));
    let mut hops = Vec::new();
    while let Some((_, packet)) = script.next_sent() {
        hops.push(packet.parse().hop_limit);
    }
    assert!(!hops.is_empty() && hops.iter().all(|hops| *hops == 200), "{hops:?}");
    // Unless set, it is 64.
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"data");
    assert_eq!(script.expect().hop_limit, 64);
}

#[test]
fn must_38_slivers_are_not_sent_into_a_window_that_is_nearly_full() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.window = 2000);
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[1u8; 5000]);
    // 2000 bytes of window take one segment; the 540 bytes of room that are left are less
    // than half of the largest window the peer has offered.
    let first = sent(&mut script, &mut peer);
    assert_eq!(first.iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1460]);
    peer.send(&mut script, ACK, b"");
    let second = sent(&mut script, &mut peer);
    assert_eq!(second.iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1460]);
    // A window of half the largest one is worth filling.
    peer.window = 1000;
    peer.send(&mut script, ACK, b"");
    assert_eq!(sent(&mut script, &mut peer).iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1000]);
    // A smaller one is filled when nothing is on its way that would open it further.
    peer.window = 300;
    peer.send(&mut script, ACK, b"");
    assert_eq!(sent(&mut script, &mut peer).iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [300]);
}

#[test]
fn shld_7_small_pieces_wait_for_what_is_on_its_way() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"a");
    assert_eq!(peer.expect(&mut script).data, b"a", "nothing is on its way: the piece goes at once");
    script.write(&stream, b"b");
    script.write(&stream, b"c");
    script.expect_nothing();
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).data, b"bc", "what waited goes together");
    // A full segment does not wait.
    script.write(&stream, &[1u8; 1460]);
    assert_eq!(peer.expect(&mut script).data.len(), 1460);
}

#[test]
fn must_17_the_application_can_turn_nagle_off() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    for piece in [&b"a"[..], b"b", b"c"] {
        script.write(&stream, piece);
        assert_eq!(peer.expect(&mut script).data, piece);
    }
    // And on again.
    stream.set_nodelay(false).unwrap();
    script.write(&stream, b"d");
    script.expect_nothing();
    // From the start, by the options of the connection.
    let (mut script, mut peer, stream) = established_with(TcpOptions { nodelay: true, ..TcpOptions::default() });
    script.write(&stream, b"a");
    script.write(&stream, b"b");
    assert_eq!(sent(&mut script, &mut peer).len(), 2);
}

// The PUSH flag.

#[test]
fn may_16_data_that_waits_is_sent_together() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"first");
    peer.expect(&mut script);
    for piece in [&b"one "[..], b"two ", b"three"] {
        script.write(&stream, piece);
    }
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).data, b"one two three");
}

#[test]
fn shld_27_successive_pushes_collapse_into_one() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"first");
    peer.expect(&mut script);
    script.write(&stream, b"one ");
    script.write(&stream, b"two");
    peer.send(&mut script, ACK, b"");
    let segment = peer.expect(&mut script);
    assert_eq!((segment.data.len(), segment.flags), (7, ACK | PSH), "two writes, one segment, one push");
}

#[test]
fn may_15_every_write_is_pushed() {
    // The application has no push flag to set: what it writes is pushed, see MUST-61.
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"a write");
    assert!(peer.expect(&mut script).flags.contains(PSH));
}

#[test]
fn must_60_data_is_not_held_back_for_want_of_a_push() {
    // Whatever is written goes out as soon as the windows and Nagle's algorithm let it.
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"x");
    assert_eq!(peer.expect(&mut script).data, b"x");
    script.write(&stream, b"y");
    script.expect_nothing();
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).data, b"y");
}

#[test]
fn must_61_the_last_segment_of_what_was_written_is_pushed() {
    let (mut script, mut peer, stream) = Script::established();
    stream.set_nodelay(true).unwrap();
    script.write(&stream, &[4u8; 3000]);
    let segments = sent(&mut script, &mut peer);
    let pushed: Vec<bool> = segments.iter().map(|segment| segment.flags.contains(PSH)).collect();
    assert_eq!(pushed, [false, false, true]);
}

#[test]
fn may_17_data_is_handed_over_with_or_without_a_push() {
    let (mut script, mut peer, stream) = Script::established();
    peer.send(&mut script, ACK, b"no push");
    assert_eq!(stream.try_recv().unwrap().unwrap(), &b"no push"[..]);
    peer.send(&mut script, ACK | PSH, b"push");
    assert_eq!(stream.try_recv().unwrap().unwrap(), &b"push"[..]);
}

#[test]
fn shld_28_segments_are_as_large_as_they_can_be() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, &[4u8; 10_000]);
    let sizes: Vec<usize> = sent(&mut script, &mut peer).iter().map(|segment| segment.data.len()).collect();
    assert_eq!(sizes, [1460, 1460, 1460, 1460, 1460, 1460], "full segments; the rest waits for an acknowledgment");
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).data.len(), 10_000 - 6 * 1460);
}

// Connections that fail.

#[test]
fn must_20_a_connection_that_gets_no_answer_is_closed() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    script.sleep(secs(924));
    assert_eq!(sent(&mut script, &mut peer).len(), 16, "the segment and fifteen more of it");
    assert_eq!(stream.info().state, State::Established);
    script.sleep(secs(1));
    assert_eq!(stream.info().state, State::Closed);
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
    script.expect_nothing();
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn must_21_the_application_sets_the_time_after_which_a_connection_is_given_up() {
    let (mut script, _peer, stream) = Script::established();
    stream.set_user_timeout(Some(secs(5))).unwrap();
    script.write(&stream, b"data");
    // The timeouts fall at 0.2, 0.6, 1.4, 3.0 and 6.2 seconds; the last one finds that the
    // data has waited for more than five.
    script.sleep(ms(6100));
    assert_eq!(stream.info().state, State::Established);
    script.sleep(ms(100));
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
}

#[test]
fn shld_9_the_application_learns_of_retransmissions() {
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"data");
    script.sleep(secs(2));
    let info = stream.info();
    assert_eq!((info.timeouts, info.bytes_retransmitted, info.state), (3, 12, State::Established));
}

#[test]
fn shld_10_the_way_is_looked_at_anew_after_three_retransmissions() {
    // Three timeouts make the connection look for its way again. The connection goes on.
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    script.sleep(secs(4));
    assert_eq!(stream.info().timeouts, 4);
    assert_eq!(sent(&mut script, &mut peer).len(), 5);
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn shld_11_a_connection_is_given_up_after_no_less_than_100_seconds() {
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, b"data");
    script.sleep(secs(100));
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn must_22_a_syn_is_sent_again_like_data() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.run_until(tcpip::Instant::from_secs(300));
    let mut times = Vec::new();
    while let Some((at, syn)) = script.next_sent() {
        let tcpip_sim::packet::Transport::Tcp(segment) = syn.parse().transport else { panic!() };
        assert_eq!(segment.flags, SYN);
        times.push(at.as_millis() / 1000);
    }
    // The timeout starts at a second and doubles.
    assert_eq!(times, [0, 1, 3, 7, 15, 31, 63, 127, 191]);
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
    assert_eq!(script.stack.connection_count(), 1);
    drop(stream);
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn must_23_a_syn_is_sent_again_for_at_least_three_minutes() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.run_until(tcpip::Instant::from_secs(254));
    let mut last = tcpip::Instant::ZERO;
    while let Some((at, _)) = script.next_sent() {
        last = at;
    }
    assert!(last >= tcpip::Instant::from_secs(180), "{last:?}");
    assert_eq!(stream.info().state, State::SynSent);
    script.sleep(secs(1));
    assert_eq!(stream.info().state, State::Closed);
}

// Keep-alive.

fn keepalive(idle: u64, interval: u64, probes: u32) -> Option<Keepalive> {
    Some(Keepalive { idle: secs(idle), interval: secs(interval), probes })
}

#[test]
fn may_5_an_idle_connection_can_be_probed() {
    let (mut script, mut peer, _stream) = established_with(TcpOptions { keepalive: keepalive(60, 10, 3), ..TcpOptions::default() });
    script.sleep(secs(60));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
}

#[test]
fn must_24_the_application_asks_for_keepalives() {
    let (mut script, mut peer, stream) = Script::established();
    script.sleep(secs(100));
    script.expect_nothing();
    stream.set_keepalive(keepalive(60, 10, 3)).unwrap();
    // The connection has been idle for longer than a minute already.
    script.sleep(secs(1));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
    stream.set_keepalive(None).unwrap();
    script.sleep(secs(1000));
    script.expect_nothing();
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn must_25_keepalives_are_off_unless_asked_for() {
    assert_eq!(TcpOptions::default().keepalive, None);
    let (mut script, _peer, stream) = Script::established();
    script.sleep(secs(30 * 24 * 3600));
    script.expect_nothing();
    assert_eq!(stream.info().state, State::Established);
}

#[test]
fn must_26_keepalives_are_sent_only_when_the_connection_is_idle() {
    let (mut script, mut peer, stream) = established_with(TcpOptions { keepalive: keepalive(60, 10, 3), ..TcpOptions::default() });
    // Traffic every 50 seconds: never idle for a minute.
    for _ in 0..10 {
        script.sleep(secs(50));
        peer.send(&mut script, ACK | PSH, b"x");
        script.sleep(ms(500));
        assert!(sent(&mut script, &mut peer).iter().all(|segment| segment.seq == peer.ack), "an acknowledgment, no probe");
    }
    assert_eq!(script.read(&stream).len(), 10);
    script.sleep(secs(59));
    script.expect_nothing();
    script.sleep(secs(1));
    assert_eq!(peer.expect(&mut script).seq, peer.ack.wrapping_sub(1));
}

#[test]
fn must_27_the_times_of_keepalives_can_be_set() {
    let (mut script, _peer, stream) = established_with(TcpOptions { keepalive: keepalive(10, 2, 3), ..TcpOptions::default() });
    script.run_until(tcpip::Instant::from_secs(100));
    let mut times = Vec::new();
    while let Some((at, packet)) = script.next_sent() {
        let tcpip_sim::packet::Transport::Tcp(segment) = packet.parse().transport else { panic!() };
        times.push((at.as_millis() / 1000, segment.flags));
    }
    // Idle for ten seconds, three probes two seconds apart, then the connection is reset.
    assert_eq!(times, [(10, ACK), (12, ACK), (14, ACK), (16, RST | ACK)]);
    assert_eq!(stream.try_recv().err(), Some(Error::TimedOut));
}

#[test]
fn must_28_keepalives_start_after_no_less_than_two_hours_unless_set() {
    assert!(Keepalive::default().idle >= secs(7200));
    let (mut script, mut peer, _stream) = established_with(TcpOptions { keepalive: Some(Keepalive::default()), ..TcpOptions::default() });
    script.sleep(secs(7199));
    script.expect_nothing();
    script.sleep(secs(1));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
}

#[test]
fn must_29_a_keepalive_that_gets_no_answer_does_not_end_the_connection() {
    let (mut script, mut peer, stream) = established_with(TcpOptions { keepalive: keepalive(60, 10, 3), ..TcpOptions::default() });
    // Two probes are lost; the third is answered.
    script.sleep(secs(60 + 10 + 10));
    assert_eq!(sent(&mut script, &mut peer).len(), 3);
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().state, State::Established);
    // The count starts over: again two probes may be lost.
    script.sleep(secs(60 + 10 + 10));
    assert_eq!(sent(&mut script, &mut peer).len(), 3);
    peer.send(&mut script, ACK, b"");
    script.sleep(secs(59));
    assert_eq!(stream.info().state, State::Established);
    script.expect_nothing();
}

#[test]
fn shld_12_keepalives_carry_no_data() {
    let (mut script, mut peer, _stream) = established_with(TcpOptions { keepalive: keepalive(60, 10, 3), ..TcpOptions::default() });
    script.sleep(secs(60));
    let probe = peer.expect(&mut script);
    assert_eq!((probe.flags, probe.seq, probe.data.len()), (ACK, peer.ack.wrapping_sub(1), 0));
}

#[test]
fn may_6_keepalives_carry_no_garbage_byte() {
    // Peers that need a byte of data to answer are not catered for: a keepalive of this
    // stack is always empty, however many go unanswered.
    let (mut script, mut peer, _stream) = established_with(TcpOptions { keepalive: keepalive(60, 10, 3), ..TcpOptions::default() });
    script.sleep(secs(85));
    assert!(sent(&mut script, &mut peer).iter().all(|probe| probe.data.is_empty()));
}

#[test]
fn a_peer_answers_keepalives_of_the_stack_s_peer() {
    // The other way round: a probe from the peer is answered with an acknowledgment, and its
    // own acknowledgment counts.
    let (mut script, mut peer, _stream) = Script::established();
    let mut probe = peer.segment(&script, ACK, b"");
    probe.seq = peer.seq.wrapping_sub(1);
    script.inject(&probe.build());
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (ACK, peer.seq));
    assert_eq!(script.stack.stats().dropped(DropReason::OutOfWindow), 0);
    // And one with a byte of garbage, which is not taken: it arrived before.
    let mut probe = peer.segment(&script, ACK, b"\0");
    probe.seq = peer.seq.wrapping_sub(1);
    script.inject(&probe.build());
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(script.stack.stats().dropped(DropReason::Duplicate), 1);
}
