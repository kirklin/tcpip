//! Listeners: those that answer a SYN at once and those that ask the application first, and
//! what an application can do with a connection on its way in.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::icmpv4;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, Handshake, Interface, ListenOptions, Local, Reject, TcpListener, Unreachable};
use tcpip_sim::packet::Transport;
use tcpip_sim::{Peer, Script, now, poll_once};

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
fn a_syn_can_be_turned_away_as_unreachable() {
    for (why, code) in [
        (Unreachable::Network, icmpv4::unreachable::NETWORK),
        (Unreachable::Host, icmpv4::unreachable::HOST),
        (Unreachable::Port, icmpv4::unreachable::PORT),
        (Unreachable::Prohibited, icmpv4::unreachable::ADMINISTRATIVELY_PROHIBITED),
    ] {
        let (mut script, listener) = asking();
        let mut peer = Peer::v4(80);
        peer.send(&mut script, SYN, b"");
        listener.try_accept().unwrap().reject(Reject::Unreachable(why));
        script.collect();
        let parsed = script.expect();
        assert_eq!((parsed.src, parsed.dst), (peer.stack.ip(), peer.addr.ip()));
        let Transport::Icmpv4(message, quote) = parsed.transport else { panic!("{parsed:?}") };
        assert_eq!(message, icmpv4::Message::DestinationUnreachable { code, mtu: 0 });
        // The error quotes the SYN: its addresses, its ports and its sequence number.
        assert_eq!((quote.len(), quote[0], quote[9]), (28, 0x45, 6), "an IPv4 header without options, for TCP");
        assert_eq!((&quote[12..16], &quote[16..20]), (&[10, 0, 0, 2][..], &[10, 0, 0, 1][..]));
        assert_eq!(&quote[20..28], [&peer.addr.port().to_be_bytes()[..], &80u16.to_be_bytes(), &peer.seq.wrapping_sub(1).to_be_bytes()].concat());
        script.expect_nothing();
        assert_eq!(script.stack.connection_count(), 0);
    }
    // The same over IPv6.
    let (mut script, listener) = asking();
    let mut peer = Peer::v6(80);
    peer.send(&mut script, SYN, b"");
    listener.try_accept().unwrap().reject(Reject::Unreachable(Unreachable::Host));
    script.collect();
    let parsed = script.expect();
    assert!(matches!(parsed.transport, Transport::Icmpv6(tcpip::wire::icmpv6::Message::DestinationUnreachable { .. }, _)), "{parsed:?}");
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
fn a_connection_that_ends_before_the_application_takes_it_leaves_its_room() {
    for handshake in [Handshake::Immediate, Handshake::OnAccept] {
        let mut script = Script::new();
        let options = ListenOptions { handshake, backlog: 2, ..ListenOptions::default() };
        let listener = script.stack.tcp_listen(Local::Port(80), options).unwrap();
        // Peers that wait for the application and reset their connections before it comes,
        // many times over what the listener takes.
        for port in 0..10u16 {
            let mut peer = Peer::new(&format!("10.0.0.2:{}", 41_000 + port), "10.0.0.1:80");
            if handshake == Handshake::Immediate {
                peer.open(&mut script);
            } else {
                peer.send(&mut script, SYN, b"");
            }
            peer.send(&mut script, RST, b"");
            script.expect_nothing();
        }
        assert_eq!(script.stack.connection_count(), 0);
        // Those that come now are taken as ever: no cookie, no drop.
        for port in [42_001, 42_002] {
            let mut peer = Peer::new(&format!("10.0.0.2:{port}"), "10.0.0.1:80");
            if handshake == Handshake::Immediate {
                peer.open(&mut script);
            } else {
                peer.send(&mut script, SYN, b"");
            }
        }
        let stats = script.stack.stats();
        assert_eq!((stats.tcp().cookies_sent, stats.dropped(DropReason::Backlog)), (0, 0));
        assert_eq!(listener.try_accept().unwrap().peer_addr().port(), 42_001);
        assert_eq!(listener.try_accept().unwrap().peer_addr().port(), 42_002);
        assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    }
}

#[test]
fn a_handshake_that_ends_after_its_listener_is_gone_is_reset_and_nothing_more() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    drop(listener);
    // The peer finishes the handshake and closes its half in one segment.
    peer.send(&mut script, ACK | Flags::FIN, b"");
    assert!(peer.expect(&mut script).flags.contains(RST));
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn a_listener_takes_no_backlog_of_nothing() {
    let script = Script::new();
    let options = ListenOptions { backlog: 0, ..ListenOptions::default() };
    assert_eq!(script.stack.tcp_listen(Local::Port(80), options).err(), Some(Error::InvalidInput));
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

// SYN cookies.

/// A listener on port 80 that remembers two handshakes at a time, with both places taken by
/// peers that never finish theirs.
fn full() -> (Script, TcpListener) {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { backlog: 2, ..ListenOptions::default() }).unwrap();
    for port in [50_001, 50_002] {
        let mut peer = Peer::new(&format!("10.0.0.2:{port}"), "10.0.0.1:80");
        peer.send(&mut script, SYN, b"");
        assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    }
    assert_eq!(script.stack.connection_count(), 2);
    (script, listener)
}

#[test]
fn a_listener_without_room_answers_with_a_cookie() {
    let (mut script, listener) = full();
    let mut peer = Peer::v4(80);
    peer.mss = Some(1400);
    peer.wscale = Some(5);
    peer.sack = true;
    peer.timestamps = true;
    peer.window = 1000;
    peer.send(&mut script, SYN, b"");
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.ack), (SYN | ACK, peer.seq));
    assert_eq!((answer.options.window_scale.is_some(), answer.options.sack_permitted, answer.options.timestamp.is_some()), (true, true, true));
    // Nothing is remembered of it.
    assert_eq!(script.stack.connection_count(), 2);
    assert_eq!(script.stack.stats().tcp().cookies_sent, 1);
    assert_eq!(script.stack.stats().dropped(DropReason::Backlog), 0);
    // The acknowledgment brings the connection with it, and data at once.
    script.sleep(Duration::from_millis(30));
    peer.send(&mut script, ACK | Flags::PSH, b"with data");
    assert_eq!(script.stack.connection_count(), 3);
    assert_eq!(script.stack.stats().tcp().cookies_accepted, 1);
    let incoming = listener.try_accept().unwrap();
    assert_eq!((incoming.mss(), incoming.window_scale(), incoming.sack_permitted(), incoming.timestamps()), (Some(1380), Some(5), true, true));
    let stream = now(incoming.accept()).unwrap();
    assert_eq!(script.read(&stream), b"with data");
    let info = stream.info();
    // The largest size a cookie tells of that the peer takes, less the timestamps; the
    // window as the peer scales it; the round trip, which the timestamp of a cookie makes
    // longer by 63 ms at most.
    assert_eq!((info.state, info.mss, info.peer_window), (State::Established, 1380 - 12, 1000 << 5));
    assert!(info.smoothed_rtt.is_some_and(|rtt| rtt >= Duration::from_millis(30) && rtt < Duration::from_millis(94)), "{info:?}");
    // The peer's permission to report what arrived is remembered too.
    while script.next_sent().is_some() {}
    let mut ahead = peer.segment(&script, ACK, b"later");
    ahead.seq = peer.seq.wrapping_add(100);
    script.inject(&ahead.build());
    assert_eq!(peer.expect(&mut script).options.sack_blocks(), [(peer.seq.wrapping_add(100), peer.seq.wrapping_add(105))]);
}

#[test]
fn a_cookie_without_a_timestamp_remembers_the_segment_size_alone() {
    let (mut script, listener) = full();
    let mut peer = Peer::v4(80);
    peer.wscale = Some(5);
    peer.sack = true;
    peer.window = 1000;
    peer.send(&mut script, SYN, b"");
    let answer = peer.expect(&mut script);
    assert_eq!((answer.options.window_scale, answer.options.sack_permitted, answer.options.mss), (None, false, Some(1460)));
    peer.send(&mut script, ACK, b"");
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    let info = stream.info();
    assert_eq!((info.mss, info.peer_window), (1460, 1000));
}

#[test]
fn a_cookie_tells_no_larger_segments_than_the_peer_named() {
    let (mut script, listener) = full();
    let mut peer = Peer::v4(80);
    peer.mss = Some(100);
    peer.send(&mut script, SYN, b"");
    peer.expect(&mut script);
    peer.send(&mut script, ACK, b"");
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    assert_eq!(stream.info().mss, 48);
    script.write(&stream, &[7u8; 300]);
    while script.next_sent_pending() {
        assert!(peer.expect(&mut script).data.len() <= 100);
    }
}

#[test]
fn an_echo_that_no_cookie_went_out_with_is_refused() {
    let (mut script, listener) = full();
    let mut peer = Peer::v4(80);
    peer.timestamps = true;
    peer.wscale = Some(5);
    peer.send(&mut script, SYN, b"");
    let answer = peer.expect(&mut script);
    let (sent, _) = answer.options.timestamp.unwrap();
    // The right cookie, with an echo of a timestamp that this end never sent: one from far
    // back, and one from what is yet to come.
    for echo in [sent.wrapping_sub(1 << 30), sent.wrapping_add(10_000)] {
        let mut forged = peer.segment(&script, ACK, b"");
        forged.options.timestamp = Some((peer.timestamp(&script), echo));
        script.inject(&forged.build());
        assert_eq!(peer.expect(&mut script).flags, RST);
    }
    assert_eq!((script.stack.connection_count(), script.stack.stats().tcp().cookies_accepted), (2, 0));
    // The echo of the timestamp the cookie went out with brings the connection.
    peer.send(&mut script, ACK, b"");
    let incoming = listener.try_accept().unwrap();
    assert_eq!(incoming.window_scale(), Some(5));
}

#[test]
fn answers_to_syns_wait_in_the_output_queue_no_further_than_its_limit() {
    let (mut script, _listener) = full();
    script.collect();
    while script.next_sent().is_some() {}
    // A flood of SYNs while the device takes nothing: every one is answered with a cookie,
    // as far as the output queue has room.
    let syns: Vec<Vec<u8>> = (0..5000u32)
        .map(|index| {
            let peer = Peer::new(&format!("10.0.1.{}:{}", 1 + index % 250, 1024 + index), "10.0.0.1:80");
            peer.segment(&script, SYN, b"").build()
        })
        .collect();
    script.port.input(script.now(), syns.iter().map(|syn| tcpip::Received::borrowed(syn)));
    let stats = script.stack.stats();
    assert_eq!((stats.tcp().cookies_sent, script.port.waiting()), (5000, 4096));
    assert_eq!(stats.dropped(DropReason::QueueFull), 5000 - 4096);
}

#[test]
fn an_acknowledgment_that_brings_no_cookie_of_the_listener_is_refused() {
    let (mut script, listener) = full();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    let answer = peer.expect(&mut script);
    // A guess at the cookie.
    let mut guess = peer.segment(&script, ACK, b"");
    guess.ack = answer.seq.wrapping_add(1).wrapping_add(8);
    script.inject(&guess.build());
    assert_eq!(peer.expect(&mut script).flags, RST);
    // The right one, from another port.
    let mut other = peer.segment(&script, ACK, b"");
    other.src_port = 40_001;
    script.inject(&other.build());
    assert!(script.expect().src == peer.stack.ip());
    assert_eq!((script.stack.connection_count(), script.stack.stats().tcp().cookies_accepted), (2, 0));
    // The right one, too late: a cookie is good for a minute or two.
    script.sleep(secs(200));
    while script.next_sent().is_some() {}
    peer.send(&mut script, ACK, b"");
    assert_eq!(peer.expect(&mut script).flags, RST);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    // A listener that never gave out a cookie takes none.
    let mut script = Script::new();
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut stray = Peer::v4(80);
    stray.ack = 12_345;
    stray.send(&mut script, ACK, b"");
    assert_eq!(stray.expect(&mut script).flags, RST);
}

#[test]
fn a_connection_from_a_cookie_needs_room_among_those_that_wait() {
    let (mut script, listener) = full();
    let mut peers = Vec::new();
    for port in 0..3u16 {
        let mut peer = Peer::new(&format!("10.0.0.2:{}", 42_000 + port), "10.0.0.1:80");
        peer.send(&mut script, SYN, b"");
        peer.expect(&mut script);
        peers.push(peer);
    }
    // Two finish their handshakes and wait for the application; the third finds no room.
    for peer in &mut peers {
        peer.send(&mut script, ACK, b"");
    }
    assert_eq!((script.stack.stats().tcp().cookies_accepted, script.stack.stats().dropped(DropReason::Backlog)), (2, 1));
    script.expect_nothing();
    // Once the application has taken one, the third gets in when it sends again.
    let _stream = now(listener.try_accept().unwrap().accept()).unwrap();
    let mut again = peers[2].segment(&script, ACK | Flags::PSH, b"hello?");
    again.seq = peers[2].seq;
    script.inject(&again.build());
    assert_eq!(script.stack.stats().tcp().cookies_accepted, 3);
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
    // Turned away now, the peer is reset: its handshake was answered.
    incoming.reject(Reject::Unreachable(Unreachable::Host));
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
