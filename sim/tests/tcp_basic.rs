//! A connection from beginning to end: the handshake in both directions, data both ways,
//! and the ways a connection closes.

use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, ListenOptions, Local, TcpOptions, TcpStream};
use tcpip_sim::{Peer, Script, now, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const FIN: Flags = Flags::FIN;
const RST: Flags = Flags::RST;
const PSH: Flags = Flags::PSH;

/// A stack that listens on port 80, a peer that has connected to it, and the stream.
fn connected() -> (Script, Peer, TcpStream) {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.expect_nothing();
    (script, peer, stream)
}

#[test]
fn a_connection_that_waited_for_a_removed_interface_goes_on_through_another() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    // A handshake of a tenth of a second: the connection has no more than two segments
    // waiting in the queues at that rate.
    peer.send(&mut script, SYN, b"");
    peer.expect(&mut script);
    script.sleep(Duration::from_millis(100));
    peer.send(&mut script, ACK, b"");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    // The peer is reached through another interface for a while, whose device takes
    // nothing: the connection stops once two segments wait there.
    let other = script.stack.add_interface(tcpip::Interface::ip()).unwrap();
    other.add_address("192.168.7.1/24".parse().unwrap()).unwrap();
    script.stack.add_route(format!("{}/32", Script::PEER_V4).parse().unwrap(), tcpip::Route::through(&other)).unwrap();
    let start = peer.ack;
    script.write(&stream, &[7; 20_000]);
    script.expect_nothing();
    assert_eq!(other.port(0).waiting(), 2);
    // Once it is removed, what waited there is dropped, and the connection goes on through
    // the interface that is left, with what its window has room for.
    other.remove().unwrap();
    assert_eq!(script.stack.stats().dropped(DropReason::InterfaceRemoved), 2);
    script.collect();
    let mut sent = Vec::new();
    while script.next_sent_pending() {
        let segment = peer.expect(&mut script);
        sent.push((segment.seq.wrapping_sub(start), segment.data.len() as u32));
    }
    let mss = sent[0].1;
    assert_eq!(sent, (2..10).map(|at| (at * mss, mss)).collect::<Vec<_>>());
}

#[test]
fn a_peer_opens_a_connection() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (SYN | ACK, 1001));
    assert_eq!(answer.options.mss, Some(1460), "the stack names what its interface carries");
    assert_eq!((answer.options.window_scale, answer.options.sack_permitted, answer.options.timestamp), (None, false, None), "the stack offers what the peer offered");
    assert_eq!(answer.window, 65_535);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock), "the handshake is not done");
    assert_eq!(script.stack.connection_count(), 1);
    peer.send(&mut script, ACK, b"");
    script.expect_nothing();
    let incoming = listener.try_accept().unwrap();
    assert_eq!((incoming.peer_addr(), incoming.local_addr()), (peer.addr, peer.stack));
    let stream = now(incoming.accept()).unwrap();
    assert_eq!(stream.info().state, State::Established);
    assert_eq!((stream.local_addr().unwrap(), stream.peer_addr().unwrap()), (peer.stack, peer.addr));
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    assert_eq!(script.stack.stats().dropped_total(), 0);
}

#[test]
fn the_stack_opens_a_connection() {
    let mut script = Script::new();
    let connect = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default());
    script.collect();
    let stream = connect.into_stream().unwrap();
    assert!(poll_once(std::future::poll_fn(|cx| stream.poll_established(cx))).is_none());
    assert_eq!(stream.info().state, State::SynSent);
    let local = stream.local_addr().unwrap();
    assert_eq!(local.ip(), Script::local_v4());
    assert!(local.port() >= 49_152);
    let mut peer = Peer::new("10.0.0.2:8080", &local.to_string());
    let syn = peer.take(&mut script);
    assert_eq!(syn.options.mss, Some(1460));
    assert_eq!((syn.options.window_scale, syn.options.sack_permitted), (Some(7), true), "the stack offers a window scale for its largest buffer and SACK");
    assert!(syn.options.timestamp.is_some_and(|(_, echo)| echo == 0));
    assert_eq!(syn.ack, 0);
    now(std::future::poll_fn(|cx| stream.poll_established(cx))).unwrap();
    assert_eq!(stream.info().state, State::Established);
    script.expect_nothing();
}

#[test]
fn data_goes_both_ways() {
    let (mut script, mut peer, stream) = connected();
    peer.send(&mut script, ACK | PSH, b"hello stack");
    // The first segments of a connection are acknowledged at once.
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.ack, ack.data.len()), (ACK, 1012, 0));
    assert_eq!(stream.try_recv().unwrap().unwrap(), &b"hello stack"[..]);
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));

    let mut data = Bytes::from_static(b"hello peer");
    assert_eq!(stream.try_send(&mut data), Ok(10));
    script.collect();
    let segment = peer.expect(&mut script);
    assert_eq!((segment.flags, &segment.data[..], segment.ack), (ACK | PSH, &b"hello peer"[..], 1012));
    assert_eq!(stream.info().in_flight, 10);
    peer.send(&mut script, ACK, b"");
    script.expect_nothing();
    let info = stream.info();
    assert_eq!((info.in_flight, info.bytes_acked, info.bytes_sent, info.bytes_received), (0, 10, 10, 11));
    assert!(info.smoothed_rtt.is_some());
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn both_ends_close_in_turn() {
    let (mut script, mut peer, stream) = connected();
    // The stack finishes first.
    stream.try_shutdown().unwrap();
    script.collect();
    let fin = peer.expect(&mut script);
    assert_eq!(fin.flags, FIN | ACK);
    assert_eq!(stream.info().state, State::FinWait1);
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().state, State::FinWait2);
    // The peer still sends, and then finishes too.
    peer.send(&mut script, ACK | PSH, b"last words");
    peer.expect(&mut script);
    peer.send(&mut script, FIN | ACK, b"");
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.ack), (ACK, peer.seq));
    assert_eq!(stream.info().state, State::TimeWait);
    assert_eq!(stream.try_recv().unwrap().unwrap(), &b"last words"[..]);
    assert_eq!(stream.try_recv().unwrap(), None, "the peer has finished");
    let mut more = Bytes::from_static(b"x");
    assert_eq!(stream.try_send(&mut more).err(), Some(Error::Closed));
    // A FIN that is sent again is acknowledged again while the connection lingers.
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
    drop(stream);
    assert_eq!(script.stack.connection_count(), 0);
    script.sleep(Duration::from_secs(59));
    peer.seq -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK, "the wait started anew");
    script.sleep(Duration::from_secs(61));
    // Nothing is left of the connection: a late segment is answered with a reset.
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, RST);
    assert_eq!(script.stack.stats().dropped(DropReason::NoConnection), 1);
}

#[test]
fn the_peer_closes_first() {
    let (mut script, mut peer, stream) = connected();
    peer.send(&mut script, FIN | ACK, b"");
    let ack = peer.expect(&mut script);
    assert_eq!((ack.flags, ack.ack), (ACK, 1002));
    assert_eq!(stream.info().state, State::CloseWait);
    assert_eq!(stream.try_recv().unwrap(), None);
    // The stack may still send.
    let mut data = Bytes::from_static(b"still here");
    stream.try_send(&mut data).unwrap();
    script.collect();
    assert_eq!(peer.expect(&mut script).data, b"still here");
    peer.send(&mut script, ACK, b"");
    drop(stream);
    script.collect();
    let fin = peer.expect(&mut script);
    assert_eq!(fin.flags, FIN | ACK);
    assert_eq!(script.stack.connection_count(), 1, "the connection waits for its FIN to be acknowledged");
    peer.send(&mut script, ACK, b"");
    assert_eq!(script.stack.connection_count(), 0);
    script.expect_nothing();
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn both_ends_close_at_once() {
    let (mut script, mut peer, stream) = connected();
    stream.try_shutdown().unwrap();
    script.collect();
    assert_eq!(peer.expect(&mut script).flags, FIN | ACK);
    // The peer's FIN crosses the stack's: it does not acknowledge it.
    peer.ack -= 1;
    peer.send(&mut script, FIN | ACK, b"");
    peer.ack += 1;
    assert_eq!(stream.info().state, State::Closing);
    assert_eq!(peer.expect(&mut script).flags, ACK);
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().state, State::TimeWait);
    script.expect_nothing();
}

#[test]
fn a_reset_ends_a_connection() {
    let (mut script, mut peer, stream) = connected();
    let waiting = poll_once(stream.recv());
    assert!(waiting.is_none());
    peer.send(&mut script, RST, b"");
    script.expect_nothing();
    assert_eq!(stream.info().state, State::Closed);
    assert_eq!(stream.try_recv().err(), Some(Error::ConnectionReset));
    let mut data = Bytes::from_static(b"x");
    assert_eq!(stream.try_send(&mut data).err(), Some(Error::ConnectionReset));
    assert_eq!(script.stack.connection_count(), 1, "the application still holds it");
    drop(stream);
    assert_eq!(script.stack.connection_count(), 0);
    // The two ends are free for a new connection.
    let listener_gone = Peer::v4(80).segment(&script, SYN, b"").build();
    script.inject(&listener_gone);
    let mut peer = Peer::v4(80);
    assert_eq!(peer.expect(&mut script).flags, RST | ACK, "the listener went with the test's helper");
}

#[test]
fn an_abort_resets_the_peer() {
    let (mut script, mut peer, stream) = connected();
    peer.send(&mut script, ACK | PSH, b"unread");
    peer.expect(&mut script);
    stream.abort();
    script.collect();
    let reset = peer.expect(&mut script);
    assert_eq!((reset.flags, reset.seq, reset.ack), (RST | ACK, peer.ack, peer.seq));
    assert_eq!(stream.try_recv().err(), Some(Error::Closed));
    assert_eq!(script.stack.memory_used(), 0);
}

#[test]
fn dropping_a_stream_with_unread_data_resets_the_peer() {
    let (mut script, mut peer, stream) = connected();
    peer.send(&mut script, ACK | PSH, b"nobody reads this");
    peer.expect(&mut script);
    drop(stream);
    script.collect();
    assert_eq!(peer.expect(&mut script).flags, RST | ACK);
    assert_eq!((script.stack.connection_count(), script.stack.memory_used()), (0, 0));
}

#[test]
fn data_for_a_stream_that_was_dropped_is_answered_with_a_reset() {
    let (mut script, mut peer, stream) = connected();
    drop(stream);
    script.collect();
    assert_eq!(peer.expect(&mut script).flags, FIN | ACK);
    peer.send(&mut script, ACK, b"");
    peer.send(&mut script, ACK | PSH, b"too late");
    let reset = peer.expect(&mut script);
    assert_eq!(reset.flags, RST | ACK);
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn a_closed_port_answers_with_a_reset() {
    let mut script = Script::new();
    let mut peer = Peer::v4(81);
    peer.send(&mut script, SYN, b"");
    let reset = peer.expect(&mut script);
    // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
    assert_eq!((reset.flags, reset.seq, reset.ack), (RST | ACK, 0, 1001));
    // A segment with an acknowledgment is answered at the sequence number it acknowledges.
    peer.ack = 7777;
    peer.send(&mut script, ACK, b"data");
    let reset = peer.expect(&mut script);
    assert_eq!((reset.flags, reset.seq), (RST, 7777));
    // A reset is not answered.
    peer.send(&mut script, RST, b"");
    script.expect_nothing();
    assert_eq!(script.stack.stats().dropped(DropReason::NoConnection), 3);
}

#[test]
fn a_connection_refused_is_reported() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    let syn = peer.expect(&mut script);
    peer.seq = 0;
    peer.ack = syn.seq.wrapping_add(1);
    peer.send(&mut script, RST | ACK, b"");
    assert_eq!(now(std::future::poll_fn(|cx| stream.poll_established(cx))).err(), Some(Error::ConnectionRefused));
    script.expect_nothing();
}
