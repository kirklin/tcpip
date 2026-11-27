//! Scripts of behaviour that the specifications determine, each run against two targets: the
//! stack in this process, and the TCP of the system's kernel behind a TUN interface. A
//! script that passes on both expects what RFC 9293 and RFC 5961 say and nothing that is
//! this stack's own way of doing things.
//!
//! Against the kernel the scripts need the rights to create an interface, and the feature
//! `kernel`:
//!
//! ```text
//! cargo test -p tcpip-sim --features kernel --test both -- --ignored --test-threads=1
//! ```

use std::time::Duration;

use tcpip::wire::tcp::Flags;
use tcpip_sim::Peer;
use tcpip_sim::packet::Segment;
use tcpip_sim::target::{Failure, PATIENCE, Read, Stray, TIMER, Target};

const SYN: Flags = Flags::SYN;
const ACK: Flags = Flags::ACK;
const FIN: Flags = Flags::FIN;
const RST: Flags = Flags::RST;
const PSH: Flags = Flags::PSH;

/// Long enough for a target to send what it has no business sending.
const SHORT: Duration = Duration::from_millis(300);

/// The port of the target that the scripts use: one that no system here has a service on.
/// macOS's AirPlay receiver listens on port 7000 of every address.
const PORT: u16 = 8407;

/// What a segment is: its SYN, FIN, RST and ACK flags. Whether a target pushes is its own
/// affair.
fn kind(segment: &Segment) -> Flags {
    Flags(segment.flags.0 & (SYN.0 | FIN.0 | RST.0 | ACK.0))
}

/// A connection that the script's host has opened to the target, and that the target's
/// application has accepted.
fn passive(target: &mut dyn Target) -> (Peer, usize) {
    let listener = target.listen(PORT);
    let mut peer = target.remote(PORT);
    peer.open(target);
    let connection = target.accept(listener, PATIENCE).expect("the connection is handed to the application");
    (peer, connection)
}

/// A connection that the target has opened to the script's host.
fn active(target: &mut dyn Target) -> (Peer, usize) {
    let mut peer = target.remote(PORT);
    let connection = target.connect(PORT, peer.addr);
    peer.take(target);
    assert_eq!(target.connected(connection), Ok(()));
    (peer, connection)
}

/// Reads `len` bytes from a connection.
fn read(target: &mut dyn Target, connection: usize, len: usize) -> Vec<u8> {
    let mut data = Vec::new();
    while data.len() < len {
        match target.read(connection, PATIENCE) {
            Read::Data(more) => data.extend_from_slice(&more),
            other => panic!("after {} bytes of {len}: {other:?}", data.len()),
        }
    }
    data
}

/// Writes all of `data` to a connection.
fn write(target: &mut dyn Target, connection: usize, data: &[u8]) {
    assert_eq!(target.write(connection, data), Ok(data.len()));
}

fn a_syn_for_a_port_nobody_listens_on_is_reset(target: &mut dyn Target) {
    // RFC 9293, section 3.10.7.1: <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>.
    let mut peer = target.remote(PORT);
    peer.send(target, SYN, b"");
    let reset = peer.expect(target);
    assert_eq!((kind(&reset), reset.seq, reset.ack), (RST | ACK, 0, peer.seq));
    target.quiet(SHORT);
}

fn an_acknowledgment_for_a_port_nobody_listens_on_is_reset(target: &mut dyn Target) {
    // RFC 9293, section 3.10.7.1: <SEQ=SEG.ACK><CTL=RST>.
    let mut peer = target.remote(PORT);
    peer.ack = 77_000;
    peer.send(target, ACK, b"");
    let reset = peer.expect(target);
    assert_eq!((kind(&reset), reset.seq), (RST, 77_000));
    // A reset is never answered.
    peer.send(target, RST, b"");
    target.quiet(SHORT);
}

fn a_listener_answers_a_syn_and_hands_the_connection_over(target: &mut dyn Target) {
    let listener = target.listen(PORT);
    let mut peer = target.remote(PORT);
    assert_eq!(target.accept(listener, SHORT), None);
    let answer = peer.open(target);
    assert!(answer.options.mss.is_some(), "the answer names the largest segment the target takes");
    let connection = target.accept(listener, PATIENCE).expect("the connection is handed to the application");
    assert_eq!(target.read(connection, SHORT), Read::Nothing);
    target.quiet(SHORT);
}

fn data_in_order_is_acknowledged_and_handed_to_the_application(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    peer.send(target, ACK | PSH, b"hello");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(read(target, connection, 5), b"hello");
}

fn data_behind_a_gap_waits_until_the_gap_is_closed(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    // The second half first: it is answered at once with what is still expected.
    let mut later = peer.segment(target, ACK | PSH, b"world");
    later.seq = peer.seq.wrapping_add(5);
    target.inject(&later.build());
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(target.read(connection, SHORT), Read::Nothing);
    // The first half closes the gap: both are acknowledged and read.
    peer.send(target, ACK | PSH, b"hello");
    peer.seq = peer.seq.wrapping_add(5);
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(read(target, connection, 10), b"helloworld");
}

fn data_that_arrives_twice_is_acknowledged_again_and_read_once(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    peer.send(target, ACK | PSH, b"hello");
    assert_eq!(peer.expect(target).ack, peer.seq);
    let mut again = peer.segment(target, ACK | PSH, b"hello");
    again.seq = peer.seq.wrapping_sub(5);
    target.inject(&again.build());
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(read(target, connection, 5), b"hello");
    assert_eq!(target.read(connection, SHORT), Read::Nothing);
}

fn what_the_application_writes_is_sent(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    let at = peer.ack;
    write(target, connection, b"response");
    let segment = peer.expect(target);
    assert_eq!((kind(&segment), segment.seq, segment.ack, &segment.data[..]), (ACK, at, peer.seq, &b"response"[..]));
    peer.send(target, ACK, b"");
    target.quiet(SHORT);
}

fn data_that_is_not_acknowledged_is_sent_again(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    write(target, connection, b"again and again");
    let first = peer.expect(target);
    let (_, _, second) = target.segment_within(TIMER).expect("the data is sent again");
    assert_eq!((second.seq, &second.data), (first.seq, &first.data));
    peer.send(target, ACK, b"");
    target.quiet(SHORT);
}

fn segments_are_no_larger_than_the_peer_said_it_takes(target: &mut dyn Target) {
    let listener = target.listen(PORT);
    let mut peer = target.remote(PORT);
    peer.mss = Some(536);
    peer.open(target);
    let connection = target.accept(listener, PATIENCE).unwrap();
    let data: Vec<u8> = (0..2000u32).map(|index| (index % 251) as u8).collect();
    write(target, connection, &data);
    let mut received = Vec::new();
    while received.len() < data.len() {
        let expected = peer.ack;
        let segment = peer.expect(target);
        assert!(segment.data.len() <= 536, "a segment of {} bytes", segment.data.len());
        if segment.seq == expected {
            received.extend_from_slice(&segment.data);
        }
        peer.send(target, ACK, b"");
    }
    assert_eq!(received, data);
}

fn a_peer_without_room_is_only_probed(target: &mut dyn Target) {
    // The peer offers room for 4,096 bytes and takes them without making more: its window
    // closes where its right edge was. A window that a receiver shrinks instead, which RFC
    // 9293 (section 3.8.6.2.2) asks it not to do, some systems take no notice of; illumos
    // turns away a handshake whose window is smaller still.
    let listener = target.listen(PORT);
    let mut peer = target.remote(PORT);
    peer.window = 4096;
    peer.open(target);
    let connection = target.accept(listener, PATIENCE).expect("the connection is handed to the application");
    let filling: Vec<u8> = (0..4096u32).map(|index| (index % 251) as u8).collect();
    write(target, connection, &filling);
    let mut first = Vec::new();
    while first.len() < filling.len() {
        let expected = peer.ack;
        let segment = peer.expect(target);
        if segment.seq == expected {
            first.extend_from_slice(&segment.data);
        }
    }
    assert_eq!(first, filling);
    peer.window = 0;
    peer.send(target, ACK, b"");
    let start = peer.ack;
    write(target, connection, b"waits");
    // The window is probed (RFC 9293, section 3.8.6.1): with nothing, or with one byte.
    let (_, _, probe) = target.segment_within(TIMER).expect("the window is probed");
    assert!(probe.data.len() <= 1, "a probe carries {} bytes", probe.data.len());
    // Room: what waited arrives.
    peer.window = 65_535;
    peer.send(target, ACK, b"");
    let mut received = [None; 5];
    while received.iter().any(Option::is_none) {
        let (_, _, segment) = target.next_segment();
        let at = segment.seq.wrapping_sub(start) as usize;
        for (offset, byte) in segment.data.iter().enumerate() {
            if let Some(slot) = received.get_mut(at.wrapping_add(offset)) {
                *slot = Some(*byte);
            }
        }
    }
    assert_eq!(received.map(Option::unwrap), *b"waits");
    peer.ack = start.wrapping_add(5);
    peer.send(target, ACK, b"");
}

fn a_peer_that_closes_first_is_followed(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    peer.send(target, FIN | ACK, b"");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(target.read(connection, PATIENCE), Read::End);
    // The other direction is still open (RFC 9293, section 3.6).
    write(target, connection, b"bye");
    let data = peer.expect(target);
    assert_eq!((kind(&data), &data.data[..]), (ACK, &b"bye"[..]));
    peer.send(target, ACK, b"");
    // The application closes: a FIN, and with its acknowledgment the connection is gone.
    target.close(connection);
    let fin = peer.expect(target);
    assert_eq!((kind(&fin), fin.ack), (FIN | ACK, peer.seq));
    peer.send(target, ACK, b"");
    target.quiet(SHORT);
    // Whatever comes for it now is reset: <SEQ=SEG.ACK><CTL=RST>.
    peer.send(target, ACK, b"");
    let reset = peer.expect(target);
    assert_eq!((kind(&reset), reset.seq), (RST, peer.ack));
}

fn an_application_that_closes_first_still_reads(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    target.shutdown(connection);
    let fin = peer.expect(target);
    assert_eq!((kind(&fin), fin.ack), (FIN | ACK, peer.seq));
    peer.send(target, ACK, b"");
    // The peer goes on sending, and the application reads it.
    peer.send(target, ACK | PSH, b"late");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(read(target, connection, 4), b"late");
    // The peer closes too.
    peer.send(target, FIN | ACK, b"");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.seq, answer.ack), (ACK, peer.ack, peer.seq));
    assert_eq!(target.read(connection, PATIENCE), Read::End);
    // The connection lingers: a FIN that is sent again, as by a peer that missed the
    // acknowledgment, is acknowledged again (RFC 9293, section 3.10.7.4, TIME-WAIT).
    let mut again = peer.segment(target, FIN | ACK, b"");
    again.seq = peer.seq.wrapping_sub(1);
    target.inject(&again.build());
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
}

fn both_ends_close_at_once(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    target.shutdown(connection);
    let fin = peer.expect(target);
    assert_eq!(kind(&fin), FIN | ACK);
    // The peer's FIN was sent before it saw the target's: it does not acknowledge it.
    let mut crossing = peer.segment(target, FIN | ACK, b"");
    crossing.ack = fin.seq;
    target.inject(&crossing.build());
    peer.seq = peer.seq.wrapping_add(1);
    // The answer acknowledges the peer's FIN. A target whose own FIN is still unacknowledged
    // may send it again with the answer, at the sequence number it had.
    let answer = peer.expect(target);
    assert!(kind(&answer) == ACK || (kind(&answer) == FIN | ACK && answer.seq == fin.seq), "the answer is {answer:?}");
    assert_eq!(answer.ack, peer.seq);
    peer.send(target, ACK, b"");
    assert_eq!(target.read(connection, PATIENCE), Read::End);
    target.quiet(SHORT);
}

fn an_application_that_aborts_resets_the_peer(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    target.abort(connection);
    // RFC 9293, section 3.10.4: <SEQ=SND.NXT><CTL=RST>.
    let reset = peer.expect(target);
    assert!(reset.flags.contains(RST));
    assert_eq!(reset.seq, peer.ack);
    // Nothing is left of the connection.
    peer.send(target, ACK, b"");
    let reset = peer.expect(target);
    assert_eq!((kind(&reset), reset.seq), (RST, peer.ack));
}

fn a_reset_at_the_next_expected_sequence_number_ends_the_connection(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    peer.send(target, RST, b"");
    assert_eq!(target.read(connection, PATIENCE), Read::Failed(Failure::Reset));
    target.quiet(SHORT);
}

fn resets_elsewhere_in_the_window_are_challenged_ignored_or_obeyed(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    let mut reset = peer.segment(target, RST, b"");
    reset.seq = peer.seq.wrapping_add(10);
    target.inject(&reset.build());
    match target.stray_reset() {
        // RFC 5961, section 3.2: <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>.
        Stray::Challenged => {
            let challenge = peer.expect(target);
            assert_eq!((kind(&challenge), challenge.seq, challenge.ack), (ACK, peer.ack, peer.seq));
        }
        Stray::Ignored => target.quiet(SHORT),
        // RFC 9293, section 3.10.7.4: a reset in the window ends the connection.
        Stray::Obeyed => {
            assert_eq!(target.read(connection, PATIENCE), Read::Failed(Failure::Reset));
            target.quiet(SHORT);
            return;
        }
    }
    // The connection goes on.
    peer.send(target, ACK | PSH, b"alive");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 5), b"alive");
}

fn a_reset_outside_the_window_is_ignored(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    for offset in [0u32.wrapping_sub(1000), 1 << 20] {
        let mut reset = peer.segment(target, RST, b"");
        reset.seq = peer.seq.wrapping_add(offset);
        target.inject(&reset.build());
        target.quiet(SHORT);
    }
    peer.send(target, ACK | PSH, b"alive");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 5), b"alive");
}

fn syns_on_an_open_connection_are_challenged_ignored_or_obeyed(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    let mut syn = peer.segment(target, SYN, b"");
    syn.seq = peer.seq.wrapping_add(100);
    target.inject(&syn.build());
    match target.stray_syn() {
        // RFC 5961, section 4.2: <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>.
        Stray::Challenged => {
            let challenge = peer.expect(target);
            assert_eq!((kind(&challenge), challenge.seq, challenge.ack), (ACK, peer.ack, peer.seq));
        }
        Stray::Ignored => target.quiet(SHORT),
        // RFC 9293, section 3.10.7.4: a SYN in the window is an error, answered with a reset,
        // and the connection ends.
        Stray::Obeyed => {
            let reset = peer.expect(target);
            assert!(reset.flags.contains(RST), "the answer is {reset:?}");
            assert_eq!(reset.seq, peer.ack);
            assert_eq!(target.read(connection, PATIENCE), Read::Failed(Failure::Reset));
            return;
        }
    }
    peer.send(target, ACK | PSH, b"alive");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 5), b"alive");
}

fn data_beyond_the_window_is_answered_with_what_is_expected(target: &mut dyn Target) {
    // RFC 9293, section 3.10.7.4: a segment that is not acceptable is acknowledged.
    let (mut peer, connection) = passive(target);
    let mut far = peer.segment(target, ACK | PSH, b"far away");
    far.seq = peer.seq.wrapping_add(1 << 20);
    target.inject(&far.build());
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.seq, answer.ack), (ACK, peer.ack, peer.seq));
    assert_eq!(target.read(connection, SHORT), Read::Nothing);
}

fn a_segment_with_a_wrong_checksum_is_ignored(target: &mut dyn Target) {
    let (mut peer, connection) = passive(target);
    let mut damaged = peer.segment(target, ACK | PSH, b"damaged");
    damaged.checksum_error = 1;
    target.inject(&damaged.build());
    target.quiet(SHORT);
    assert_eq!(target.read(connection, SHORT), Read::Nothing);
    peer.send(target, ACK | PSH, b"whole");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 5), b"whole");
}

fn the_target_opens_a_connection(target: &mut dyn Target) {
    let mut peer = target.remote(PORT);
    let connection = target.connect(PORT, peer.addr);
    let syn = peer.take(target);
    assert!(syn.options.mss.is_some(), "the SYN names the largest segment the target takes");
    assert_eq!(target.connected(connection), Ok(()));
    write(target, connection, b"ping");
    let data = peer.expect(target);
    assert_eq!((kind(&data), &data.data[..]), (ACK, &b"ping"[..]));
    peer.send(target, ACK | PSH, b"pong");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 4), b"pong");
}

fn an_open_that_the_peer_refuses_fails(target: &mut dyn Target) {
    let mut peer = target.remote(PORT);
    let connection = target.connect(PORT, peer.addr);
    // <SEQ=0><ACK=SEG.SEQ+1><CTL=RST,ACK>, as a host answers that has nobody listening.
    // Windows sends its SYN twice more before it gives up, and is answered the same way.
    let refused = loop {
        let syn = peer.expect(target);
        assert_eq!(kind(&syn), SYN);
        peer.seq = 0;
        peer.send(target, RST | ACK, b"");
        if let Some(outcome) = target.opened(connection, SHORT) {
            break outcome;
        }
    };
    assert_eq!(refused, Err(Failure::Refused));
    target.quiet(SHORT);
}

fn a_syn_that_is_not_answered_is_sent_again(target: &mut dyn Target) {
    let mut peer = target.remote(PORT);
    let connection = target.connect(PORT, peer.addr);
    let first = peer.expect(target);
    let (_, _, second) = target.segment_within(TIMER).expect("the SYN is sent again");
    assert_eq!((kind(&first), kind(&second), second.seq), (SYN, SYN, first.seq));
    peer.send(target, SYN | ACK, b"");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(target.connected(connection), Ok(()));
}

fn both_ends_open_at_once(target: &mut dyn Target) {
    // RFC 9293, section 3.5, figure 8: each end sends a SYN before it sees the other's.
    let mut peer = target.remote(PORT);
    let connection = target.connect(PORT, peer.addr);
    let syn = peer.expect(target);
    assert_eq!(kind(&syn), SYN);
    peer.send(target, SYN, b"");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.seq, answer.ack), (SYN | ACK, syn.seq, peer.seq));
    peer.send(target, ACK, b"");
    assert_eq!(target.connected(connection), Ok(()));
    peer.send(target, ACK | PSH, b"open");
    assert_eq!(peer.expect(target).ack, peer.seq);
    assert_eq!(read(target, connection, 4), b"open");
}

fn a_connection_that_the_target_opened_closes_like_any_other(target: &mut dyn Target) {
    let (mut peer, connection) = active(target);
    target.shutdown(connection);
    let fin = peer.expect(target);
    assert_eq!((kind(&fin), fin.ack), (FIN | ACK, peer.seq));
    peer.send(target, FIN | ACK, b"");
    let answer = peer.expect(target);
    assert_eq!((kind(&answer), answer.ack), (ACK, peer.seq));
    assert_eq!(target.read(connection, PATIENCE), Read::End);
}

/// Every script, once against each target.
macro_rules! scripts {
    ($($name:ident,)*) => {
        mod on_the_stack {
            use tcpip_sim::StackTarget;

            $(
                #[test]
                fn $name() {
                    super::$name(&mut StackTarget::new());
                }
            )*
        }

        #[cfg(feature = "kernel")]
        mod on_the_kernel {
            use tcpip_sim::kernel::KernelTarget;

            $(
                #[test]
                #[ignore = "creates an interface: needs the rights of root"]
                fn $name() {
                    super::$name(&mut KernelTarget::new());
                }
            )*
        }
    };
}

scripts! {
    a_syn_for_a_port_nobody_listens_on_is_reset,
    an_acknowledgment_for_a_port_nobody_listens_on_is_reset,
    a_listener_answers_a_syn_and_hands_the_connection_over,
    data_in_order_is_acknowledged_and_handed_to_the_application,
    data_behind_a_gap_waits_until_the_gap_is_closed,
    data_that_arrives_twice_is_acknowledged_again_and_read_once,
    what_the_application_writes_is_sent,
    data_that_is_not_acknowledged_is_sent_again,
    segments_are_no_larger_than_the_peer_said_it_takes,
    a_peer_without_room_is_only_probed,
    a_peer_that_closes_first_is_followed,
    an_application_that_closes_first_still_reads,
    both_ends_close_at_once,
    an_application_that_aborts_resets_the_peer,
    a_reset_at_the_next_expected_sequence_number_ends_the_connection,
    resets_elsewhere_in_the_window_are_challenged_ignored_or_obeyed,
    a_reset_outside_the_window_is_ignored,
    syns_on_an_open_connection_are_challenged_ignored_or_obeyed,
    data_beyond_the_window_is_answered_with_what_is_expected,
    a_segment_with_a_wrong_checksum_is_ignored,
    the_target_opens_a_connection,
    an_open_that_the_peer_refuses_fails,
    a_syn_that_is_not_answered_is_sent_again,
    both_ends_open_at_once,
    a_connection_that_the_target_opened_closes_like_any_other,
}
