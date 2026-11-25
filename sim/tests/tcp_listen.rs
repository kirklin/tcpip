//! Listeners: those that answer a SYN at once and those that ask the application first, and
//! what an application can do with a connection on its way in.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, Handshake, Interface, ListenOptions, Local, Reject, TcpListener};
use tcpip_sim::{Peer, Script, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const RST: Flags = Flags::RST;

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// A stack with a listener on port 80 that asks the application before it answers a SYN.
fn asking() -> (Script, TcpListener) {
    let script = Script::new();
    let options = ListenOptions { handshake: Handshake::OnAccept, ..ListenOptions::default() };
    let listener = script.stack.tcp_listen(Local::Port(80), options).unwrap();
    (script, listener)
}

#[test]
fn a_syn_waits_for_the_application_to_decide() {
    let (mut script, listener) = asking();
    let mut peer = Peer::v4(80);
    peer.wscale = Some(4);
    peer.sack = true;
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    peer.send(&mut script, SYN, b"");
    script.expect_nothing();
    // The application gets the connection with what its SYN said.
    let incoming = listener.try_accept().unwrap();
    assert_eq!((incoming.peer_addr(), incoming.local_addr()), (peer.addr, peer.stack));
    assert_eq!((incoming.mss(), incoming.window_scale(), incoming.sack_permitted(), incoming.timestamps()), (Some(1460), Some(4), true, false));
    assert_eq!(incoming.interface(), script.interface.id());
    // The peer sends its SYN again: still nothing, and no second connection.
    script.sleep(secs(1));
    let mut again = peer.segment(&script, SYN, b"");
    again.seq = peer.seq.wrapping_sub(1);
    script.inject(&again.build());
    script.expect_nothing();
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    assert_eq!(script.stack.connection_count(), 1);
    // The application takes it: now the SYN is answered, and the handshake goes its way.
    let mut accepting = pin!(incoming.accept());
    let mut context = Context::from_waker(Waker::noop());
    assert!(accepting.as_mut().poll(&mut context).is_pending());
    script.collect();
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (SYN | ACK, peer.seq));
    assert_eq!((answer.options.window_scale.is_some(), answer.options.sack_permitted), (true, true));
    peer.send(&mut script, ACK, b"");
    let Poll::Ready(Ok(stream)) = accepting.as_mut().poll(&mut context) else { panic!("the handshake is done") };
    assert_eq!(stream.info().state, State::Established);
    peer.send(&mut script, ACK | Flags::PSH, b"hello");
    assert_eq!(script.read(&stream), b"hello");
}

#[test]
fn a_syn_can_be_turned_away_with_a_reset() {
    let (mut script, listener) = asking();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    listener.try_accept().unwrap().reject(Reject::Reset);
    script.collect();
    let reset = peer.expect(&mut script);
    assert_eq!((reset.flags, reset.seq, reset.ack), (RST | ACK, 0, peer.seq));
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn a_syn_can_be_left_without_an_answer() {
    let (mut script, listener) = asking();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    listener.try_accept().unwrap().ignore();
    script.collect();
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
    // The SYN that the peer sends next is a new one to the listener.
    let mut again = peer.segment(&script, SYN, b"");
    again.seq = peer.seq.wrapping_sub(1);
    script.inject(&again.build());
    // Letting go of the connection without a decision is the same as ignoring it.
    drop(listener.try_accept().unwrap());
    script.collect();
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn a_syn_nobody_decides_about_is_forgotten_after_a_minute() {
    let (mut script, listener) = asking();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    // The application has taken it and does nothing with it.
    let incoming = listener.try_accept().unwrap();
    script.sleep(secs(59));
    assert_eq!(script.stack.connection_count(), 1);
    script.sleep(secs(1));
    script.expect_nothing();
    // What it does now comes too late.
    assert_eq!(poll_once(incoming.accept()).map(|taken| taken.err()), Some(Some(Error::TimedOut)));
    script.collect();
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
    // One that nobody has even taken from the listener goes the same way.
    let mut other = Peer::new("10.0.0.2:40001", "10.0.0.1:80");
    other.send(&mut script, SYN, b"");
    script.sleep(secs(60));
    assert_eq!(script.stack.connection_count(), 0);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
}

#[test]
fn no_more_syns_wait_than_the_listener_takes() {
    let mut script = Script::new();
    let options = ListenOptions { handshake: Handshake::OnAccept, backlog: 3, ..ListenOptions::default() };
    let listener = script.stack.tcp_listen(Local::Port(80), options).unwrap();
    for port in 0..5u16 {
        Peer::new(&format!("10.0.0.2:{}", 41_000 + port), "10.0.0.1:80").send(&mut script, SYN, b"");
    }
    assert_eq!(script.stack.connection_count(), 3);
    assert_eq!(script.stack.stats().dropped(DropReason::Backlog), 2);
    script.expect_nothing();
    // One is decided: there is room for another.
    listener.try_accept().unwrap().ignore();
    Peer::new("10.0.0.2:41009", "10.0.0.1:80").send(&mut script, SYN, b"");
    assert_eq!(script.stack.connection_count(), 3);
}

#[test]
fn a_listener_for_everything_learns_what_was_dialed() {
    let mut script = Script::with(Interface::ip().any_address(true));
    let options = ListenOptions { handshake: Handshake::OnAccept, ..ListenOptions::default() };
    let listener = script.stack.tcp_listen(Local::Any, options).unwrap();
    let mut peer = Peer::new("10.0.0.2:40000", "93.184.216.34:443");
    peer.send(&mut script, SYN, b"");
    let incoming = listener.try_accept().unwrap();
    assert_eq!(incoming.local_addr(), "93.184.216.34:443".parse().unwrap());
    let mut accepting = pin!(incoming.accept());
    let mut context = Context::from_waker(Waker::noop());
    assert!(accepting.as_mut().poll(&mut context).is_pending());
    script.collect();
    // The answer comes from the address that was dialed.
    let answer = peer.expect(&mut script);
    assert_eq!(answer.flags, SYN | ACK);
    peer.send(&mut script, ACK, b"");
    let Poll::Ready(Ok(stream)) = accepting.as_mut().poll(&mut context) else { panic!("the handshake is done") };
    assert_eq!(stream.local_addr(), Ok("93.184.216.34:443".parse().unwrap()));
}

#[test]
fn a_listener_that_answers_at_once_drops_syns_it_has_no_room_for() {
    let mut script = Script::new();
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { backlog: 2, ..ListenOptions::default() }).unwrap();
    for port in [50_001, 50_002] {
        let mut peer = Peer::new(&format!("10.0.0.2:{port}"), "10.0.0.1:80");
        peer.send(&mut script, SYN, b"");
        assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    }
    Peer::v4(80).send(&mut script, SYN, b"");
    script.expect_nothing();
    assert_eq!((script.stack.connection_count(), script.stack.stats().dropped(DropReason::Backlog)), (2, 1));
}

#[test]
fn a_listener_that_answers_at_once_hands_over_finished_handshakes() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock), "the handshake is not done");
    peer.send(&mut script, ACK, b"");
    let incoming = listener.try_accept().unwrap();
    assert_eq!(incoming.mss(), Some(1460));
    // Turned away now, the peer is reset.
    incoming.reject(Reject::Reset);
    script.collect();
    assert!(peer.expect(&mut script).flags.contains(RST));
    // One that is ignored hears nothing until it sends.
    let mut other = Peer::new("10.0.0.2:40001", "10.0.0.1:80");
    other.open(&mut script);
    listener.try_accept().unwrap().ignore();
    script.collect();
    script.expect_nothing();
    other.send(&mut script, ACK | Flags::PSH, b"anyone?");
    assert!(other.expect(&mut script).flags.contains(RST));
}
