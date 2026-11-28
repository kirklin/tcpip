//! TCP Fast Open (RFC 7413): data in the SYN, on the side that listens and on the side that
//! opens.

use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::State;
use tcpip::wire::tcp::{Cookie, Flags};
use tcpip::{Error, ListenOptions, Local, TcpListener, TcpOptions, TcpStream};
use tcpip_sim::packet::Segment;
use tcpip_sim::{Peer, Script, now, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const FIN: Flags = Flags::FIN;

fn fast() -> TcpOptions {
    TcpOptions { fast_open: true, ..TcpOptions::default() }
}

/// A stack that listens on port 80 and takes Fast Open.
fn server() -> (Script, TcpListener) {
    let script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection: fast(), ..ListenOptions::default() }).unwrap();
    (script, listener)
}

/// The peer sends a SYN with a Fast Open option and data, and returns the answer.
fn syn(script: &mut Script, peer: &mut Peer, cookie: Cookie, data: &[u8]) -> Segment {
    let mut segment = peer.segment(script, SYN, data);
    segment.options.fast_open = Some(cookie);
    script.inject(&segment.build());
    peer.seq = peer.seq.wrapping_add(1);
    peer.expect(script)
}

/// The cookie the stack gives the peer's address.
fn cookie_of(script: &mut Script) -> Cookie {
    let mut peer = Peer::new("10.0.0.2:39999", "10.0.0.1:80");
    let answer = syn(script, &mut peer, Cookie::REQUEST, b"");
    peer.send(script, ACK, b"");
    answer.options.fast_open.expect("a cookie for the asking")
}

// The side that listens.

#[test]
fn a_syn_that_asks_for_a_cookie_gets_one() {
    let (mut script, listener) = server();
    let mut peer = Peer::v4(80);
    let answer = syn(&mut script, &mut peer, Cookie::REQUEST, b"too early");
    assert_eq!((answer.flags, answer.ack), (SYN | ACK, peer.seq), "the data of a SYN without a cookie is not taken");
    let cookie = answer.options.fast_open.unwrap();
    assert_eq!(cookie.as_bytes().len(), 8);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    // The handshake goes on as any other.
    peer.send(&mut script, ACK | Flags::PSH, b"too early");
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    assert_eq!(script.read(&stream), b"too early");
    while script.next_sent().is_some() {}
    // The same address gets the same cookie, another address another.
    assert_eq!(cookie_of(&mut script), cookie);
    let mut other = Peer::new("10.0.0.3:40000", "10.0.0.1:80");
    assert_ne!(syn(&mut script, &mut other, Cookie::REQUEST, b"").options.fast_open, Some(cookie));
}

#[test]
fn a_syn_that_brings_its_cookie_is_taken_with_its_data() {
    let (mut script, listener) = server();
    let cookie = cookie_of(&mut script);
    drop(listener.try_accept());
    script.collect();
    while script.next_sent().is_some() {}
    let mut peer = Peer::v4(80);
    let answer = syn(&mut script, &mut peer, cookie, b"GET / HTTP/1.1\r\n\r\n");
    peer.seq = peer.seq.wrapping_add(18);
    assert_eq!((answer.flags, answer.ack), (SYN | ACK, peer.seq), "the SYN and its data");
    assert_eq!(answer.options.fast_open, None);
    // The application has the connection and the request before the handshake is done,
    // and its answer goes out at once.
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    assert_eq!(stream.info().state, State::SynReceived);
    assert_eq!(script.read(&stream), b"GET / HTTP/1.1\r\n\r\n");
    script.write(&stream, b"HTTP/1.1 200 OK\r\n\r\n");
    let response = peer.expect(&mut script);
    assert_eq!((response.seq, &response.data[..]), (answer.seq.wrapping_add(1), &b"HTTP/1.1 200 OK\r\n\r\n"[..]));
    stream.try_shutdown().unwrap();
    script.collect();
    assert!(peer.expect(&mut script).flags.contains(FIN));
    // The acknowledgment of all of it finishes the handshake and this end's half.
    peer.send(&mut script, ACK, b"");
    assert_eq!(stream.info().state, State::FinWait2);
    script.expect_nothing();
}

#[test]
fn an_answer_that_is_let_go_of_before_the_handshake_is_done_goes_out_whole() {
    let (mut script, listener) = server();
    let cookie = cookie_of(&mut script);
    drop(listener.try_accept());
    script.collect();
    while script.next_sent().is_some() {}
    let mut peer = Peer::v4(80);
    let answer = syn(&mut script, &mut peer, cookie, b"GET / HTTP/1.1\r\n\r\n");
    peer.seq = peer.seq.wrapping_add(18);
    let stream = now(listener.try_accept().unwrap().accept()).unwrap();
    assert_eq!(script.read(&stream), b"GET / HTTP/1.1\r\n\r\n");
    // The application answers and lets go of the connection, as a server of one request does.
    script.write(&stream, b"HTTP/1.1 200 OK\r\n\r\n");
    drop(stream);
    script.collect();
    let response = peer.expect(&mut script);
    assert_eq!((response.seq, &response.data[..], response.flags.contains(Flags::RST)), (answer.seq.wrapping_add(1), &b"HTTP/1.1 200 OK\r\n\r\n"[..], false));
    let fin = peer.expect(&mut script);
    assert_eq!(fin.flags, ACK | FIN);
    script.expect_nothing();
    // The peer's acknowledgment and FIN close the connection.
    peer.send(&mut script, ACK | FIN, b"");
    assert_eq!(peer.expect(&mut script).flags, ACK);
}

#[test]
fn the_key_that_cookies_are_made_with_changes_every_day() {
    let (mut script, listener) = server();
    let cookie = cookie_of(&mut script);
    drop(listener.try_accept());
    // A day on, the cookie is still taken, and the answer brings one of the new key.
    script.sleep(Duration::from_secs(24 * 3600));
    while script.next_sent().is_some() {}
    let mut peer = Peer::v4(80);
    let answer = syn(&mut script, &mut peer, cookie, b"data");
    assert_eq!(answer.ack, peer.seq.wrapping_add(4), "the data is taken");
    let newer = answer.options.fast_open.expect("a cookie of the new key");
    assert_ne!(newer, cookie);
    // Another day on, the old one is not taken any more; the one of the day before is, with
    // one of the key of this day.
    script.sleep(Duration::from_secs(24 * 3600));
    while script.next_sent().is_some() {}
    let mut late = Peer::new("10.0.0.2:40001", "10.0.0.1:80");
    assert_eq!(syn(&mut script, &mut late, cookie, b"data").ack, late.seq);
    let mut fresh = Peer::new("10.0.0.2:40002", "10.0.0.1:80");
    let answer = syn(&mut script, &mut fresh, newer, b"data");
    assert_eq!(answer.ack, fresh.seq.wrapping_add(4));
    let newest = answer.options.fast_open.expect("a cookie of the key of this day");
    assert!(newest != newer && newest != cookie);
    // That one is taken without another.
    let mut current = Peer::new("10.0.0.2:40003", "10.0.0.1:80");
    let answer = syn(&mut script, &mut current, newest, b"data");
    assert_eq!((answer.ack, answer.options.fast_open), (current.seq.wrapping_add(4), None));
}

#[test]
fn a_cookie_that_is_not_the_stacks_own_brings_no_data_in() {
    let (mut script, listener) = server();
    let mut peer = Peer::v4(80);
    let wrong = Cookie::new(&[0x42; 8]).unwrap();
    let answer = syn(&mut script, &mut peer, wrong, b"data");
    assert_eq!(answer.ack, peer.seq);
    assert!(answer.options.fast_open.is_some_and(|cookie| cookie != wrong), "a cookie that is good comes back");
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    // A listener that was not told to takes no notice of the option at all.
    let mut script = Script::new();
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    let answer = syn(&mut script, &mut peer, Cookie::REQUEST, b"data");
    assert_eq!((answer.ack, answer.options.fast_open), (peer.seq, None));
}

// The side that opens.

/// A stack that opens a connection with Fast Open to a peer at 10.0.0.2:8080, and the SYN
/// it sends once `first` is written, or at once when the stack has no cookie yet.
fn dial(script: &mut Script, first: Option<&[u8]>) -> (TcpStream, Peer, Option<Segment>) {
    let connect = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), fast());
    let stream = match first {
        // With a cookie at hand the stream is there before anything is sent.
        Some(_) => poll_once(connect).expect("the stream is ready at once").unwrap(),
        None => connect.into_stream().unwrap(),
    };
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    if let Some(data) = first {
        script.expect_nothing();
        let mut bytes = Bytes::copy_from_slice(data);
        assert_eq!(stream.try_send(&mut bytes), Ok(data.len()));
        script.collect();
    }
    let syn = script.next_sent_pending().then(|| peer.expect(script));
    (stream, peer, syn)
}

/// The peer answers a SYN, acknowledging `taken` bytes of the data that came with it, and
/// gives `cookie` if any.
fn answer(script: &mut Script, peer: &mut Peer, syn: &Segment, taken: u32, cookie: Option<Cookie>) {
    peer.ack = syn.seq.wrapping_add(1).wrapping_add(taken);
    let mut segment = peer.segment(script, SYN | ACK, b"");
    segment.options.fast_open = cookie;
    script.inject(&segment.build());
    peer.seq = peer.seq.wrapping_add(1);
}

/// A stack that has the cookie `[9; 8]` of the server at 10.0.0.2.
fn with_cookie() -> (Script, Cookie) {
    let mut script = Script::new();
    let cookie = Cookie::new(&[9; 8]).unwrap();
    let (stream, mut peer, syn) = dial(&mut script, None);
    let syn = syn.unwrap();
    assert_eq!((syn.flags, syn.options.fast_open, syn.data.len()), (SYN, Some(Cookie::REQUEST), 0), "the first SYN asks for a cookie");
    answer(&mut script, &mut peer, &syn, 0, Some(cookie));
    assert_eq!(peer.expect(&mut script).flags, ACK);
    assert_eq!(stream.info().state, State::Established);
    stream.abort();
    script.collect();
    while script.next_sent().is_some() {}
    (script, cookie)
}

#[test]
fn the_syn_carries_the_data_once_the_stack_has_a_cookie() {
    let (mut script, cookie) = with_cookie();
    let (stream, mut peer, syn) = dial(&mut script, Some(b"hello"));
    let syn = syn.unwrap();
    assert_eq!((syn.flags.contains(SYN), syn.options.fast_open, &syn.data[..]), (true, Some(cookie), &b"hello"[..]));
    assert_eq!(stream.info().state, State::SynSent);
    // More that is written waits for the handshake.
    let mut more = Bytes::from_static(b" world");
    assert_eq!(stream.try_send(&mut more), Ok(6));
    script.collect();
    script.expect_nothing();
    answer(&mut script, &mut peer, &syn, 5, None);
    let rest = peer.expect(&mut script);
    assert_eq!((rest.seq, &rest.data[..]), (syn.seq.wrapping_add(6), &b" world"[..]));
    let info = stream.info();
    assert_eq!((info.state, info.bytes_acked, info.bytes_retransmitted), (State::Established, 5, 0));
}

#[test]
fn data_that_the_server_did_not_take_goes_again_after_the_handshake() {
    let (mut script, cookie) = with_cookie();
    let (stream, mut peer, syn) = dial(&mut script, Some(b"hello"));
    let syn = syn.unwrap();
    assert_eq!(syn.options.fast_open, Some(cookie));
    // The server has forgotten the cookie: it takes the SYN alone.
    answer(&mut script, &mut peer, &syn, 0, None);
    let again = peer.expect(&mut script);
    assert_eq!((again.seq, &again.data[..]), (syn.seq.wrapping_add(1), &b"hello"[..]));
    assert_eq!(stream.info().state, State::Established);
    peer.send(&mut script, ACK, b"");
    // The cookie is no good any more: the next SYN asks for a new one, and goes at once.
    let (_stream, _peer, syn) = dial(&mut script, None);
    assert_eq!(syn.map(|syn| (syn.options.fast_open, syn.data.len())), Some((Some(Cookie::REQUEST), 0)));
}

#[test]
fn a_syn_with_data_that_goes_unanswered_is_sent_again_without() {
    let (mut script, _cookie) = with_cookie();
    let (stream, mut peer, syn) = dial(&mut script, Some(b"hello"));
    let syn = syn.unwrap();
    script.sleep(Duration::from_secs(1));
    let plain = peer.expect(&mut script);
    assert_eq!((plain.flags, plain.seq, plain.options.fast_open, plain.data.len()), (SYN, syn.seq, None, 0));
    answer(&mut script, &mut peer, &plain, 0, None);
    let data = peer.expect(&mut script);
    assert_eq!((data.seq, &data.data[..]), (syn.seq.wrapping_add(1), &b"hello"[..]));
    assert_eq!(stream.info().state, State::Established);
    // Something on the way may not like such SYNs: for an hour the server is opened to
    // the plain way.
    script.sleep(Duration::from_secs(3000));
    while script.next_sent().is_some() {}
    let (_stream, _peer, syn) = dial(&mut script, None);
    assert_eq!(syn.map(|syn| (syn.options.fast_open, syn.data.len())), Some((None, 0)));
    script.sleep(Duration::from_secs(700));
    while script.next_sent().is_some() {}
    let (_stream, _peer, syn) = dial(&mut script, Some(b"again"));
    assert!(syn.is_some_and(|syn| syn.options.fast_open.is_some() && syn.data == b"again"));
}

#[test]
fn an_application_that_reads_first_or_only_closes_sends_its_syn_then() {
    let (mut script, cookie) = with_cookie();
    let connect = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), fast());
    let stream = poll_once(connect).unwrap().unwrap();
    script.collect();
    script.expect_nothing();
    assert_eq!(stream.try_recv(), Err(Error::WouldBlock));
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    let syn = peer.expect(&mut script);
    assert_eq!((syn.flags, syn.options.fast_open, syn.data.len()), (SYN, Some(cookie), 0));
    // Written and finished before anything is sent: the SYN with the data, the FIN once the
    // handshake is done.
    let (stream, mut peer, syn) = dial(&mut script, Some(b"one shot"));
    let syn = syn.unwrap();
    stream.try_shutdown().unwrap();
    script.collect();
    script.expect_nothing();
    answer(&mut script, &mut peer, &syn, 8, None);
    let fin = peer.expect(&mut script);
    assert_eq!((fin.flags, fin.seq), (FIN | ACK, syn.seq.wrapping_add(9)));
    assert_eq!(stream.info().state, State::FinWait1);
}

#[test]
fn a_connection_that_does_not_ask_for_it_opens_the_plain_way() {
    let (mut script, _cookie) = with_cookie();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    let syn = peer.expect(&mut script);
    assert_eq!((syn.flags, syn.options.fast_open), (SYN, None));
    let mut early = Bytes::from_static(b"x");
    assert_eq!(stream.try_send(&mut early), Err(Error::WouldBlock));
}
