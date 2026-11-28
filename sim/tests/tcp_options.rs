//! Window scaling, timestamps and selective acknowledgments as the receiver of data
//! generates them (RFC 7323, RFC 2018, RFC 2883), and connections of a stack to itself.

use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::{Algorithm, State};
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, ListenOptions, Local, Received, TcpOptions, TcpStream};
use tcpip_sim::packet::{Segment, Sent, Transport};
use tcpip_sim::{Peer, Script, now};

const ACK: Flags = Flags::ACK;
const PSH: Flags = Flags::PSH;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Everything the stack has sent on the connection since the script last looked.
fn sent(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        segments.push(peer.expect(script));
    }
    segments
}

/// A connection whose peer takes SACK blocks, and sends timestamps if `timestamps` says so.
fn with_sack(timestamps: bool) -> (Script, Peer, TcpStream) {
    Script::established_with(ListenOptions::default(), |peer| {
        peer.sack = true;
        peer.timestamps = timestamps;
    })
}

/// The SACK blocks of a segment, as offsets from `base`.
fn blocks(segment: &Segment, base: u32) -> Vec<(u32, u32)> {
    segment.options.sack_blocks().iter().map(|(left, right)| (left.wrapping_sub(base), right.wrapping_sub(base))).collect()
}

/// Sends data that lies `offset` bytes beyond what the peer has sent in order, and returns
/// the acknowledgment.
fn send_at(script: &mut Script, peer: &mut Peer, offset: u32, data: &[u8]) -> Segment {
    let mut segment = peer.segment(script, ACK, data);
    segment.seq = peer.seq.wrapping_add(offset);
    script.inject(&segment.build());
    peer.expect(script)
}

// Window scaling.

#[test]
fn both_ends_scale_their_windows_when_both_offer_to() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.wscale = Some(3);
    peer.window = 1000;
    let answer = peer.open(&mut script);
    assert_eq!(answer.options.window_scale, Some(7), "enough to tell of the largest receive buffer, 6 MiB");
    assert_eq!(answer.window, 65_535, "the window of a SYN is not scaled");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    // The peer's window: 1000 in the field, shifted by three.
    assert_eq!(stream.info().peer_window, 8000);
    peer.send(&mut script, ACK | PSH, &[1u8; 100]);
    let ack = peer.expect(&mut script);
    // Beyond 65,535 bytes now that the window is scaled, in units of 128 bytes.
    let window = u32::from(ack.window) << 7;
    assert!((65_536..131_072).contains(&window), "{window}");
    assert_eq!(stream.info().window, window);
}

#[test]
fn windows_are_not_scaled_unless_both_ends_offer_to() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    let answer = peer.open(&mut script);
    assert_eq!(answer.options.window_scale, None);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    peer.send(&mut script, ACK | PSH, &[1u8; 100]);
    assert_eq!(peer.expect(&mut script).window, 65_435);
    assert_eq!(stream.info().peer_window, 65_535);
    // The other way round: the stack offers, the peer does not.
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    peer.take(&mut script);
    peer.send(&mut script, ACK | PSH, &[1u8; 100]);
    assert_eq!(peer.expect(&mut script).window, 65_435);
}

// Timestamps.

#[test]
fn timestamps_are_echoed() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.timestamps = true;
    script.sleep(ms(100));
    let answer = peer.open(&mut script);
    let (first, echo) = answer.options.timestamp.unwrap();
    assert_eq!(echo, peer.timestamp(&script), "the answer echoes the timestamp of the SYN");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    // The clock of the connection ticks every millisecond.
    script.sleep(ms(250));
    peer.send(&mut script, ACK | PSH, b"data");
    let (value, echo) = peer.expect(&mut script).options.timestamp.unwrap();
    assert_eq!((value.wrapping_sub(first), echo), (250, peer.timestamp(&script)));
    script.write(&stream, b"reply");
    assert!(peer.expect(&mut script).options.timestamp.is_some(), "every segment carries one");
    // A connection whose peer sends none sends none.
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    assert_eq!(peer.expect(&mut script).options.timestamp, None);
}

#[test]
fn the_timestamps_of_a_connection_never_fall() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    script.sleep(ms(300));
    peer.send(&mut script, ACK | PSH, b"first");
    let (at_300, _) = peer.expect(&mut script).options.timestamp.unwrap();
    // A caller that read the clock twenty milliseconds earlier hands its segment in after
    // one that read it later, as a thread does that was held up: the connection goes on
    // from the latest moment it knows, and what it sends carries no earlier timestamp.
    let earlier = script.now().before(ms(20));
    let late = peer.segment(&script, ACK | PSH, b"second").build();
    peer.seq = peer.seq.wrapping_add(6);
    script.port.input(earlier, [Received::borrowed(&late)]);
    script.port.output(earlier, &mut |packets| {
        for packet in packets {
            let Transport::Tcp(answer) = Sent::of(packet).parse().transport else { panic!("a segment") };
            let (value, _) = answer.options.timestamp.unwrap();
            assert!(value >= at_300, "{value} after {at_300}");
        }
    });
    script.sleep(ms(100));
    while script.next_sent().is_some() {}
    assert_eq!(script.read(&stream), b"firstsecond");
    // The peer, which holds every timestamp against the latest one it has seen, has no
    // cause to turn anything away.
    script.write(&stream, b"reply");
    let (value, _) = peer.expect(&mut script).options.timestamp.unwrap();
    assert_eq!(value.wrapping_sub(at_300), 100);
}

#[test]
fn a_timestamp_measures_the_round_trip_of_a_segment_that_was_sent_again() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    let before = stream.info().smoothed_rtt.unwrap();
    script.write(&stream, b"data");
    peer.expect(&mut script);
    script.sleep(ms(200));
    peer.expect(&mut script);
    script.sleep(ms(100));
    // The acknowledgment echoes the timestamp of the copy it answers: sent 100 ms ago.
    peer.send(&mut script, ACK, b"");
    let after = stream.info().smoothed_rtt.unwrap();
    assert!(after > before + ms(10), "{before:?} {after:?}");
    assert!(after < ms(100));
}

#[test]
fn a_segment_with_an_old_timestamp_is_dropped() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    script.sleep(ms(1000));
    peer.send(&mut script, ACK | PSH, b"new");
    peer.expect(&mut script);
    // A segment from before: its sequence number fits, its timestamp says how old it is.
    let mut old = peer.segment(&script, ACK | PSH, b"old");
    old.options.timestamp = Some((peer.timestamp(&script) - 500, peer.ts_recent));
    script.inject(&old.build());
    let ack = peer.expect(&mut script);
    assert_eq!(ack.ack, peer.seq, "the segment is answered with what is expected");
    assert_eq!(script.stack.stats().dropped(DropReason::OutOfWindow), 1);
    assert_eq!(script.read(&stream), b"new");
    // A reset is not held to its timestamp.
    let mut reset = peer.segment(&script, Flags::RST, b"");
    reset.options.timestamp = Some((1, 0));
    script.inject(&reset.build());
    assert_eq!(stream.info().state, State::Closed);
}

#[test]
fn a_segment_without_a_timestamp_is_dropped_once_both_ends_use_them() {
    let (mut script, peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    let mut bare = peer.segment(&script, ACK | PSH, b"no stamp");
    bare.options.timestamp = None;
    script.inject(&bare.build());
    script.expect_nothing();
    assert_eq!((script.stack.stats().dropped(DropReason::TransportHeader), script.read(&stream).len()), (1, 0));
    // A reset needs none.
    let reset = peer.segment(&script, Flags::RST, b"");
    assert_eq!(reset.options.timestamp, None);
    script.inject(&reset.build());
    assert_eq!(stream.info().state, State::Closed);
}

#[test]
fn after_a_long_silence_the_timestamp_of_the_peer_is_taken_whatever_it_is() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    // Twenty-five days pass; the peer's clock has started over meanwhile.
    script.sleep(Duration::from_secs(25 * 24 * 3600));
    let mut restarted = peer.segment(&script, ACK | PSH, b"again");
    let stamp = peer.ts_recent;
    restarted.options.timestamp = Some((7, stamp));
    script.inject(&restarted.build());
    peer.seq = peer.seq.wrapping_add(5);
    let ack = peer.expect(&mut script);
    assert_eq!((ack.ack, ack.options.timestamp.unwrap().1), (peer.seq, 7), "the new timestamp is echoed");
    assert_eq!(script.read(&stream), b"again");
    // From then on the latest one counts again.
    let mut next = peer.segment(&script, ACK | PSH, b"on");
    next.options.timestamp = Some((8, stamp));
    script.inject(&next.build());
    peer.seq = peer.seq.wrapping_add(2);
    assert_eq!(peer.expect(&mut script).options.timestamp.unwrap().1, 8);
}

#[test]
fn a_segment_older_by_one_tick_is_taken() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    script.sleep(ms(1000));
    // The peer stamps a segment, and sends it after one it stamped a tick later.
    let mut earlier = peer.segment(&script, ACK | PSH, b"next");
    earlier.seq = peer.seq.wrapping_add(3);
    earlier.options.timestamp = Some((peer.timestamp(&script) - 1, peer.ts_recent));
    peer.send(&mut script, ACK | PSH, b"new");
    peer.expect(&mut script);
    script.inject(&earlier.build());
    peer.seq = peer.seq.wrapping_add(4);
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(script.read(&stream), b"newnext");
    assert_eq!(script.stack.stats().dropped(DropReason::OutOfWindow), 0);
}

#[test]
fn the_timestamp_that_is_echoed_is_that_of_the_segment_in_order() {
    let (mut script, mut peer, _stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    script.sleep(ms(100));
    peer.send(&mut script, ACK | PSH, b"in order");
    let in_order = peer.timestamp(&script);
    assert_eq!(peer.expect(&mut script).options.timestamp.unwrap().1, in_order);
    // A later segment behind a gap: the echo stays that of the segment before the gap, so
    // that the sender measures from the oldest segment that is not acknowledged.
    script.sleep(ms(50));
    let ack = send_at(&mut script, &mut peer, 1000, b"behind a gap");
    assert_eq!(ack.options.timestamp.unwrap().1, in_order);
}

// Selective acknowledgments.

#[test]
fn data_behind_a_gap_is_reported() {
    let (mut script, mut peer, stream) = with_sack(false);
    let base = peer.seq;
    let ack = send_at(&mut script, &mut peer, 1000, &[2u8; 500]);
    assert_eq!((ack.ack, blocks(&ack, base)), (base, vec![(1000, 1500)]));
    // A second stretch: the one that changed last comes first.
    let ack = send_at(&mut script, &mut peer, 3000, &[4u8; 500]);
    assert_eq!(blocks(&ack, base), [(3000, 3500), (1000, 1500)]);
    let ack = send_at(&mut script, &mut peer, 1500, &[3u8; 500]);
    assert_eq!(blocks(&ack, base), [(1000, 2000), (3000, 3500)]);
    // The gap closes: what was behind it is acknowledged and no longer reported.
    let ack = send_at(&mut script, &mut peer, 0, &[1u8; 1000]);
    assert_eq!((ack.ack, blocks(&ack, base)), (base + 2000, vec![(3000, 3500)]));
    let ack = send_at(&mut script, &mut peer, 2000, &[5u8; 1000]);
    assert_eq!((ack.ack, blocks(&ack, base)), (base + 3500, vec![]));
    assert_eq!(script.read(&stream).len(), 3500);
}

#[test]
fn as_many_stretches_are_reported_as_the_header_holds() {
    for (timestamps, most) in [(false, 4), (true, 3)] {
        let (mut script, mut peer, _stream) = with_sack(timestamps);
        let base = peer.seq;
        let mut last = Vec::new();
        for gap in 1..=6u32 {
            last = blocks(&send_at(&mut script, &mut peer, gap * 1000, &[0u8; 100]), base);
            assert_eq!(last.len(), (gap as usize).min(most));
            assert_eq!(last[0], (gap * 1000, gap * 1000 + 100), "the latest one first");
        }
        let expected: Vec<(u32, u32)> = (0..most as u32).map(|back| ((6 - back) * 1000, (6 - back) * 1000 + 100)).collect();
        assert_eq!(last, expected);
    }
}

#[test]
fn data_that_arrives_twice_is_reported_as_such() {
    let (mut script, mut peer, _stream) = with_sack(false);
    let base = peer.seq;
    peer.send(&mut script, ACK, &[1u8; 1000]);
    peer.expect(&mut script);
    // All of it again: a block below the acknowledgment (RFC 2883, section 4.1). The segment
    // is counted as one that was sent again, not as one outside the window.
    let ack = send_at(&mut script, &mut peer, 0u32.wrapping_sub(1000), &[1u8; 1000]);
    assert_eq!((ack.ack, blocks(&ack, base)), (base + 1000, vec![(0, 1000)]));
    let stats = script.stack.stats();
    assert_eq!((stats.dropped(DropReason::Duplicate), stats.dropped(DropReason::OutOfWindow)), (1, 0));
    // The next acknowledgment does not report it again.
    peer.send(&mut script, ACK, &[2u8; 10]);
    assert_eq!(blocks(&peer.expect(&mut script), base), []);
    // A duplicate behind a gap: the duplicate first, then the stretch it lies in (section
    // 4.2).
    let from = peer.seq - base;
    send_at(&mut script, &mut peer, 500, &[3u8; 300]);
    let ack = send_at(&mut script, &mut peer, 600, &[3u8; 100]);
    assert_eq!(blocks(&ack, base), [(from + 600, from + 700), (from + 500, from + 800)]);
    // A segment that is partly old: the old part is reported (section 4.3).
    let ack = send_at(&mut script, &mut peer, 0u32.wrapping_sub(5), &[2u8; 20]);
    assert_eq!(ack.ack, base + from + 15);
    assert_eq!(blocks(&ack, base), [(from - 5, from), (from + 500, from + 800)]);
}

#[test]
fn a_peer_without_sack_gets_a_duplicate_acknowledgment_for_every_segment() {
    let (mut script, mut peer, _stream) = Script::established();
    let base = peer.seq;
    for gap in 1..=3u32 {
        let ack = send_at(&mut script, &mut peer, gap * 1000, &[0u8; 100]);
        assert_eq!((ack.ack, ack.options.sack_count), (base, 0));
        script.expect_nothing();
    }
    // Three segments behind a gap in one batch: three acknowledgments.
    let segments: Vec<Vec<u8>> = (4..=6u32)
        .map(|gap| {
            let mut segment = peer.segment(&script, ACK, &[0u8; 100]);
            segment.seq = base + gap * 1000;
            segment.build()
        })
        .collect();
    script.inject_all(segments.iter().map(|segment| tcpip::Received::borrowed(segment)));
    let acks = sent(&mut script, &mut peer);
    assert_eq!(acks.len(), 3);
    assert!(acks.iter().all(|ack| ack.ack == base));
}

#[test]
fn data_gives_way_to_sack_blocks() {
    // The receiver of data that has a gap to report sends data of its own: its segments
    // carry the blocks, and still fit the link.
    let (mut script, mut peer, stream) = with_sack(true);
    stream.set_nodelay(true).unwrap();
    send_at(&mut script, &mut peer, 1000, &[2u8; 100]);
    send_at(&mut script, &mut peer, 3000, &[2u8; 100]);
    script.write(&stream, &[9u8; 4000]);
    let mut sizes = Vec::new();
    while let Some((_, packet)) = script.next_sent() {
        assert!(packet.bytes.len() <= 1500, "a packet of {} bytes on a link that takes 1500", packet.bytes.len());
        let tcpip_sim::packet::Transport::Tcp(segment) = packet.parse().transport else { panic!() };
        assert_eq!(segment.options.sack_count, 2);
        sizes.push(segment.data.len());
    }
    // 1448 bytes less the sixteen that two blocks take beyond the room timestamps leave.
    assert_eq!(sizes, [1432, 1432, 1136]);
    assert_eq!(script.stack.stats().dropped(DropReason::TooBig), 0);
}

// A stack talking to itself.

/// Writes `up` bytes one way and `down` bytes the other between two streams of one stack,
/// and returns what each end read.
fn exchange(script: &mut Script, client: &TcpStream, server: &TcpStream, up: usize, down: usize) -> (Vec<u8>, Vec<u8>) {
    let pattern = |seed: u8, len: usize| -> Vec<u8> { (0..len).map(|index| (index * 31 + index / 251) as u8 ^ seed).collect() };
    let (sent_up, sent_down) = (pattern(1, up), pattern(2, down));
    let (mut unsent_up, mut unsent_down) = (Bytes::from(sent_up.clone()), Bytes::from(sent_down.clone()));
    let (mut got_up, mut got_down) = (Vec::new(), Vec::new());
    let limit = script.now() + Duration::from_secs(600);
    while got_up.len() < up || got_down.len() < down {
        let before = (got_up.len(), got_down.len(), unsent_up.len(), unsent_down.len());
        for (stream, unsent) in [(client, &mut unsent_up), (server, &mut unsent_down)] {
            match stream.try_send(unsent) {
                Ok(_) | Err(Error::WouldBlock) => {}
                Err(error) => panic!("{error}"),
            }
        }
        for (stream, got) in [(server, &mut got_up), (client, &mut got_down)] {
            while let Ok(Some(piece)) = stream.try_recv() {
                got.extend_from_slice(&piece);
            }
        }
        if before == (got_up.len(), got_down.len(), unsent_up.len(), unsent_down.len()) {
            // Nothing moves until a timer runs out: a delayed acknowledgment, as a rule.
            assert!(script.now() < limit, "the exchange is stuck: {:?} {:?}", client.info(), server.info());
            script.run_next(limit);
        }
    }
    assert!(got_up == sent_up && got_down == sent_down);
    (got_up, got_down)
}

#[test]
fn every_algorithm_moves_data_between_ends_of_one_stack() {
    for congestion in [Algorithm::Reno, Algorithm::Cubic, Algorithm::Bbr] {
        let mut script = Script::new();
        let options = TcpOptions { congestion: congestion.clone(), ..TcpOptions::default() };
        let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection: options.clone(), ..ListenOptions::default() }).unwrap();
        let client = script.stack.tcp_connect(None, "127.0.0.1:80".parse().unwrap(), options).into_stream().unwrap();
        let server = now(now(listener.accept()).unwrap().accept()).unwrap();
        let start = script.now();
        exchange(&mut script, &client, &server, 8 << 20, 1 << 20);
        let info = client.info();
        // Packets that never leave the stack take no time: the round trip is the shortest
        // there is, and the window and the rate are not held at nothing for it.
        assert!(script.now().since(start) < Duration::from_secs(1), "{congestion:?}: {info:?}");
        assert!(info.min_rtt.is_some_and(|rtt| rtt > Duration::ZERO), "{congestion:?}: {info:?}");
        assert!(info.congestion_window >= 2 * info.mss, "{congestion:?}: {info:?}");
    }
}

#[test]
fn a_stack_connects_to_itself() {
    for (listen, dial) in [("10.0.0.1:80", "10.0.0.1:80"), ("127.0.0.1:80", "127.0.0.1:80"), ("[::1]:80", "[::1]:80"), ("[fd00::1]:80", "[fd00::1]:80")] {
        let mut script = Script::new();
        let listener = script.stack.tcp_listen(Local::Addr(listen.parse().unwrap()), ListenOptions::default()).unwrap();
        let client = script.stack.tcp_connect(None, dial.parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
        // The handshake is done by the time the call returns: the packets never left.
        assert_eq!(client.info().state, State::Established, "{dial}");
        let server = now(now(listener.accept()).unwrap().accept()).unwrap();
        assert_eq!((server.peer_addr().unwrap(), client.peer_addr().unwrap()), (client.local_addr().unwrap(), server.local_addr().unwrap()));
        exchange(&mut script, &client, &server, 1 << 20, 300_000);
        // Both ends close; nothing is left.
        client.try_shutdown().unwrap();
        assert_eq!(server.try_recv(), Ok(None));
        drop(server);
        assert_eq!(client.try_recv(), Ok(None));
        drop(client);
        script.sleep(Duration::from_secs(61));
        assert_eq!((script.stack.connection_count(), script.stack.memory_used()), (0, 0));
        script.collect();
        script.expect_nothing();
        assert_eq!(script.interface.traffic().tx_packets, 0, "{dial}");
        assert_eq!(script.stack.stats().dropped_total(), 0, "{:?}", script.stack.stats().drops().collect::<Vec<_>>());
    }
}

#[test]
fn a_stack_that_dials_a_port_of_its_own_that_nobody_listens_on_is_refused() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.1:81".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(stream.info().state, State::Closed);
    assert_eq!(stream.try_recv().err(), Some(Error::ConnectionRefused));
    script.collect();
    script.expect_nothing();
}
