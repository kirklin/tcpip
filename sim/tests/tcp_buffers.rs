//! The sizes of the buffers of a connection: they follow what the application takes and what
//! the congestion window allows, and give way when the stack is short of memory.

use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::Algorithm;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, ListenOptions, Local, Received, TcpOptions, TcpStream};
use tcpip_sim::packet::Segment;
use tcpip_sim::{Peer, Script, now};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// A connection the peer has opened to port `port` over a round trip of 100 ms, with
/// windows that are scaled.
fn open(script: &mut Script, port: u16, peer_port: u16, options: TcpOptions) -> (Peer, TcpStream) {
    let listener = script.stack.tcp_listen(Local::Port(port), ListenOptions { connection: options, ..ListenOptions::default() }).unwrap();
    let mut peer = Peer::new(&format!("10.0.0.2:{peer_port}"), &format!("10.0.0.1:{port}"));
    peer.wscale = Some(7);
    peer.sack = true;
    peer.send(script, SYN, b"");
    assert_eq!(peer.expect(script).flags, SYN | ACK);
    script.sleep(ms(100));
    peer.send(script, ACK, b"");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.listeners.push(listener);
    (peer, stream)
}

/// The peer sends `len` bytes in packets of 1460 as one batch.
fn send(script: &mut Script, peer: &mut Peer, len: usize) {
    let mut frames = Vec::new();
    let mut sent = 0;
    while sent < len {
        let piece = (len - sent).min(1460);
        let mut segment = peer.segment(script, ACK, &vec![9u8; piece]);
        segment.seq = peer.seq.wrapping_add(sent as u32);
        frames.push(segment.build());
        sent += piece;
    }
    script.inject_all(frames.iter().map(|frame| Received::borrowed(frame)));
    peer.seq = peer.seq.wrapping_add(len as u32);
}

/// The last segment the stack has sent on the connection since the script last looked.
fn last(script: &mut Script, peer: &mut Peer) -> Segment {
    let mut last = None;
    while script.next_sent_pending() {
        last = Some(peer.expect(script));
    }
    last.expect("the stack has sent a segment")
}

#[test]
fn the_receive_buffer_follows_what_the_application_takes() {
    let mut script = Script::new();
    let (mut peer, stream) = open(&mut script, 80, 40_000, TcpOptions::default());
    assert_eq!(stream.info().receive_buffer, 128 << 10);
    // The peer fills the window it is told of in every round trip, and the application
    // takes everything at once.
    let mut window = 60_000usize;
    let mut sizes = Vec::new();
    for _ in 0..12 {
        send(&mut script, &mut peer, window);
        let ack = last(&mut script, &mut peer);
        assert_eq!(ack.ack, peer.seq);
        assert_eq!(script.read(&stream).len(), window);
        script.sleep(ms(100));
        // What the application took may have opened the window.
        let told = if script.next_sent_pending() { last(&mut script, &mut peer) } else { ack };
        window = (usize::from(told.window) << 7).min(1 << 23);
        sizes.push(stream.info().receive_buffer);
    }
    // The buffer keeps ahead of a peer that sends more every round trip, up to the largest
    // size a buffer may have.
    assert!(sizes.windows(2).all(|pair| pair[0] <= pair[1]), "{sizes:?}");
    assert!(sizes[3] > 400_000 && sizes[5] > 2_000_000, "{sizes:?}");
    assert_eq!(*sizes.last().unwrap(), 6 << 20, "{sizes:?}");
    assert!(window > 5 << 20, "the window tells of the buffer: {window}");
}

#[test]
fn a_buffer_that_nobody_reads_from_stays_as_it_is() {
    let mut script = Script::new();
    let (mut peer, stream) = open(&mut script, 80, 40_000, TcpOptions::default());
    for _ in 0..3 {
        send(&mut script, &mut peer, 20_000);
        last(&mut script, &mut peer);
        script.sleep(ms(100));
    }
    assert_eq!(stream.info().receive_buffer, 128 << 10);
    assert_eq!(stream.info().receive_queued, 60_000);
}

#[test]
fn a_scaled_window_closes_on_a_buffer_that_nobody_reads_from() {
    let mut script = Script::new();
    let (mut peer, stream) = open(&mut script, 80, 40_000, TcpOptions::default());
    // The application takes nothing. The peer sends all but 100 bytes of every window it is
    // told of: what is left of a window is never a whole unit of the window field.
    let mut told = 60_000usize;
    let mut sent = 0;
    for _ in 0..64 {
        send(&mut script, &mut peer, told - 100);
        sent += told - 100;
        script.sleep(ms(500));
        let ack = last(&mut script, &mut peer);
        assert_eq!(ack.ack, peer.seq, "everything within a window the peer was told of is taken");
        told = usize::from(ack.window) << 7;
        if told == 0 {
            break;
        }
    }
    assert_eq!(told, 0, "the window closes");
    // A segment without data that the peer sends after the 100 bytes left of the last window
    // that was not closed, and that arrives before them, lies at the right edge of that
    // window: it is taken, and needs no answer.
    let mut ahead = peer.segment(&script, ACK, b"");
    ahead.seq = peer.seq.wrapping_add(100);
    script.inject(&ahead.build());
    script.expect_nothing();
    // The 100 bytes are taken all the same.
    send(&mut script, &mut peer, 100);
    sent += 100;
    script.sleep(ms(500));
    let ack = last(&mut script, &mut peer);
    assert_eq!((ack.ack, ack.window), (peer.seq, 0));
    assert_eq!(stream.info().receive_queued as usize, sent);
    let stats = script.stack.stats();
    assert_eq!((stats.dropped(DropReason::ReceiveBuffer), stats.dropped(DropReason::OutOfWindow)), (0, 0));
}

#[test]
fn the_send_buffer_holds_two_congestion_windows() {
    let mut script = Script::new();
    let options = TcpOptions { congestion: Algorithm::Reno, pacing: false, ..TcpOptions::default() };
    let (mut peer, stream) = open(&mut script, 80, 40_000, options);
    assert_eq!(stream.info().send_buffer, 29_200, "two initial windows");
    let mut data = Bytes::from(vec![3u8; 4 << 20]);
    let mut windows = Vec::new();
    for _ in 0..12 {
        // The application writes whatever the buffer takes.
        let _ = stream.try_send(&mut data);
        script.collect();
        while script.next_sent_pending() {
            peer.expect(&mut script);
        }
        script.sleep(ms(100));
        peer.send(&mut script, ACK, b"");
        let info = stream.info();
        assert_eq!(u64::from(info.send_buffer), (2 * u64::from(info.congestion_window)).clamp(16 << 10, 4 << 20), "{info:?}");
        windows.push(info.congestion_window);
    }
    // The window doubles every round trip while the buffer lets the application fill it.
    assert!(windows[8] > 1 << 20, "{windows:?}");
    assert_eq!(stream.info().send_buffer, 4 << 20);
}

