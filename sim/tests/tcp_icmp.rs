//! The size of the packets a path takes: what the interface takes, and the search by probing
//! on paths that say nothing (RFC 4821).

use std::time::Duration;

use tcpip::wire::tcp::Flags;
use tcpip::{ListenOptions, TcpOptions, TcpStream};
use tcpip_sim::packet::{Segment, Transport};
use tcpip_sim::{Peer, Script};

const ACK: Flags = Flags::ACK;

/// The segments with data that the stack has sent since the script last looked.
fn data(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        let segment = peer.expect(script);
        if !segment.data.is_empty() {
            segments.push(segment);
        }
    }
    segments
}

/// The other end of a path that takes packets of `mtu` bytes at most and drops larger ones
/// without a word. It acknowledges every packet of data that arrives.
struct Path {
    mtu: usize,
    sack: bool,
    /// The data that arrived beyond a gap, as stretches of sequence numbers; the one that
    /// changed last comes first.
    ahead: Vec<(u32, u32)>,
    /// How many packets were too large and vanished.
    vanished: usize,
    delivered: usize,
}

impl Path {
    /// Takes what the stack has sent, lets through what fits, and has the peer answer it.
    fn carry(&mut self, script: &mut Script, peer: &mut Peer) {
        while let Some((_, sent)) = script.next_sent() {
            if sent.bytes.len() > self.mtu {
                self.vanished += 1;
                continue;
            }
            let Transport::Tcp(segment) = sent.parse().transport else { panic!("{sent:?}") };
            if segment.data.is_empty() {
                continue;
            }
            let (start, end) = (segment.seq, segment.seq.wrapping_add(segment.data.len() as u32));
            if start == peer.ack {
                peer.ack = end;
                self.delivered += segment.data.len();
                // What waited behind the gap that this closes is in order now.
                while let Some(index) = self.ahead.iter().position(|(left, _)| *left == peer.ack) {
                    let (left, right) = self.ahead.remove(index);
                    peer.ack = right;
                    self.delivered += right.wrapping_sub(left) as usize;
                }
            } else if end.wrapping_sub(peer.ack) < 1 << 31 && start.wrapping_sub(peer.ack) < 1 << 31 {
                // Beyond a gap: joined to what touches it there.
                let (mut left, mut right) = (start, end);
                self.ahead.retain(|(other_left, other_right)| {
                    let touches = *other_right == left || *other_left == right || (*other_left == left && *other_right == right);
                    if touches {
                        left = if *other_right == left { *other_left } else { left };
                        right = if *other_left == right { *other_right } else { right };
                    }
                    !touches
                });
                self.ahead.insert(0, (left, right));
            }
            let mut ack = peer.segment(script, ACK, b"");
            if self.sack {
                for (index, block) in self.ahead.iter().take(3).enumerate() {
                    ack.options.sack[index] = *block;
                    ack.options.sack_count = index as u8 + 1;
                }
            }
            script.inject(&ack.build());
        }
    }
}

/// A connection with a million bytes to send over a path that takes packets of `mtu` bytes
/// and says nothing about larger ones. Returns the connection once everything has arrived.
fn over_a_silent_path(mtu: usize, sack: bool) -> (Script, TcpStream, Path) {
    let options = TcpOptions { congestion: tcpip::tcp::Algorithm::Reno, pacing: false, send_buffer: (1 << 20, 4 << 20), ..TcpOptions::default() };
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |peer| {
        peer.sack = sack;
        peer.wscale = Some(7);
    });
    let total = 1_000_000;
    script.write(&stream, &vec![5u8; total]);
    let mut path = Path { mtu, sack, ahead: Vec::new(), vanished: 0, delivered: 0 };
    for _ in 0..40_000 {
        path.carry(&mut script, &mut peer);
        if path.delivered == total {
            break;
        }
        script.sleep(Duration::from_millis(5));
    }
    assert_eq!(path.delivered, total, "{:?}", stream.info());
    (script, stream, path)
}

#[test]
fn packets_that_vanish_for_their_size_make_the_connection_search_for_what_passes() {
    for sack in [false, true] {
        let (_script, stream, path) = over_a_silent_path(1400, sack);
        let info = stream.info();
        // Three timeouts in a row for packets of 1500 bytes; then segments of 1024, and
        // probes upward from there that close in on what the path takes.
        assert!((1392..=1400).contains(&info.path_mtu), "with reports {sack}: {info:?}");
        assert_eq!(info.mss, info.path_mtu - 40);
        assert_eq!(info.timeouts, 3, "{info:?}");
        // A probe that vanishes is no sign of congestion: the window was never reduced
        // for one.
        assert_eq!(info.recoveries, 0, "{info:?}");
        // The first window, what the timeouts sent again, and the probes that were too
        // long: no more than that was too large.
        assert!(path.vanished <= 20, "{} packets vanished", path.vanished);
    }
}

#[test]
fn a_search_ends_at_what_the_interface_takes() {
    // The path takes everything after all: three timeouts for another reason made the
    // connection small, and its first probe, which is as large as the interface takes,
    // brings it back up.
    let options = TcpOptions { congestion: tcpip::tcp::Algorithm::Reno, pacing: false, send_buffer: (1 << 20, 4 << 20), ..TcpOptions::default() };
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |peer| {
        peer.sack = true;
        peer.wscale = Some(7);
    });
    script.write(&stream, &vec![5u8; 300_000]);
    script.sleep(Duration::from_secs(3));
    assert_eq!((stream.info().timeouts, stream.info().path_mtu, stream.info().mss), (3, 1064, 1024));
    let mut path = Path { mtu: 1500, sack: true, ahead: Vec::new(), vanished: 0, delivered: 0 };
    while script.next_sent().is_some() {}
    for _ in 0..40_000 {
        path.carry(&mut script, &mut peer);
        if stream.info().in_flight == 0 && stream.info().send_queued == 0 {
            break;
        }
        script.sleep(Duration::from_millis(5));
    }
    let info = stream.info();
    assert_eq!((info.path_mtu, info.mss, info.send_queued), (1500, 1460, 0), "{info:?}");
    assert_eq!(path.vanished, 0);
}

#[test]
fn the_segments_follow_the_mtu_of_the_interface() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, &[5u8; 1460]);
    assert_eq!(data(&mut script, &mut peer)[0].data.len(), 1460);
    peer.send(&mut script, ACK, b"");
    script.interface.set_mtu(1300).unwrap();
    script.write(&stream, &[5u8; 2000]);
    let sent = data(&mut script, &mut peer);
    assert_eq!(sent[0].data.len(), 1260);
    assert_eq!((stream.info().mss, stream.info().path_mtu), (1260, 1300));
    // And back up again.
    peer.send(&mut script, ACK, b"");
    data(&mut script, &mut peer);
    script.interface.set_mtu(1500).unwrap();
    peer.send(&mut script, ACK, b"");
    script.write(&stream, &[5u8; 3000]);
    assert_eq!(data(&mut script, &mut peer)[0].data.len(), 1460);
}
