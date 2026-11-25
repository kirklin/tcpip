//! Segments larger than a packet coming in: packets of one connection that follow one another
//! in a batch are handled as one segment, as if the device had joined them.

use bytes::Bytes;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, ListenOptions, Received, TcpStream};
use tcpip_sim::packet::{Segment, Tcp};
use tcpip_sim::{Peer, Script};

const ACK: Flags = Flags::ACK;
const PSH: Flags = Flags::PSH;
const FIN: Flags = Flags::FIN;

/// Everything the stack has sent on the connection since the script last looked.
fn sent(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        segments.push(peer.expect(script));
    }
    segments
}

/// A segment of `len` bytes that starts `offset` bytes after what the peer has sent so far.
/// Its bytes tell where in the stream they lie.
fn piece(script: &Script, peer: &Peer, offset: u32, len: usize, flags: Flags) -> Tcp {
    let data: Vec<u8> = (offset as usize..offset as usize + len).map(|at| (at % 251) as u8).collect();
    let mut tcp = peer.segment(script, flags, &data);
    tcp.seq = peer.seq.wrapping_add(offset);
    tcp
}

/// Hands the stack `frames` as one batch and returns how many packets and how many segments
/// TCP has counted for it.
fn batch(script: &mut Script, frames: &[Vec<u8>]) -> (u64, u64) {
    let before = script.stack.stats().tcp();
    script.inject_all(frames.iter().map(|frame| Received::borrowed(frame)));
    let after = script.stack.stats().tcp();
    (after.packets_received - before.packets_received, after.segments_received - before.segments_received)
}

/// Whether `data` is the bytes of the stream from its start.
fn in_order(data: &[u8]) -> bool {
    data.iter().enumerate().all(|(at, byte)| *byte == (at % 251) as u8)
}

fn established() -> (Script, Peer, TcpStream) {
    Script::established_with(ListenOptions::default(), |peer| peer.sack = true)
}

#[test]
fn packets_that_follow_one_another_are_one_segment() {
    let (mut script, mut peer, stream) = established();
    let frames: Vec<Vec<u8>> = (0..10).map(|index| piece(&script, &peer, index * 100, 100, ACK).build()).collect();
    assert_eq!(batch(&mut script, &frames), (10, 1));
    // One acknowledgment for the batch.
    let acks = sent(&mut script, &mut peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].ack, peer.seq.wrapping_add(1000));
    let data = script.read(&stream);
    assert!(data.len() == 1000 && in_order(&data));
    assert_eq!(stream.info().bytes_received, 1000);
}

#[test]
fn a_run_ends_where_the_packets_differ() {
    let (mut script, mut peer, stream) = established();
    // A different acknowledgment number.
    let mut frames: Vec<Tcp> = (0..4).map(|index| piece(&script, &peer, index * 100, 100, ACK)).collect();
    frames[2].ack = frames[2].ack.wrapping_sub(1);
    frames[3].ack = frames[3].ack.wrapping_sub(1);
    let built: Vec<Vec<u8>> = frames.iter().map(Tcp::build).collect();
    assert_eq!(batch(&mut script, &built), (4, 2));
    peer.seq = peer.seq.wrapping_add(400);
    // A gap in the sequence numbers: what lies behind it is a segment of its own.
    let built: Vec<Vec<u8>> = [0u32, 100, 300, 400].iter().map(|offset| piece(&script, &peer, *offset, 100, ACK).build()).collect();
    assert_eq!(batch(&mut script, &built), (4, 2));
    let fill = piece(&script, &peer, 200, 100, ACK).build();
    assert_eq!(batch(&mut script, &[fill]), (1, 1));
    peer.seq = peer.seq.wrapping_add(500);
    // A segment that is pushed ends the run it is the last of; one with a FIN stands alone.
    let flags = [ACK, ACK | PSH, ACK, ACK, ACK | FIN];
    let built: Vec<Vec<u8>> = flags.iter().enumerate().map(|(index, flags)| piece(&script, &peer, index as u32 * 100, 100, *flags).build()).collect();
    assert_eq!(batch(&mut script, &built), (5, 3));
    sent(&mut script, &mut peer);
    let data = script.read(&stream);
    assert_eq!(data.len(), 1400);
    // Each stretch counted from where the peer was when it was made.
    assert!(in_order(&data[..400]) && in_order(&data[400..900]) && in_order(&data[900..]));
    assert_eq!(stream.try_recv(), Ok(None), "the FIN arrived behind all the data");
}

#[test]
fn options_that_differ_keep_packets_apart() {
    let (mut script, peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    let mut frames: Vec<Tcp> = (0..4).map(|index| piece(&script, &peer, index * 100, 100, ACK)).collect();
    // The last two carry a later timestamp.
    for frame in &mut frames[2..] {
        let (value, echo) = frame.options.timestamp.unwrap();
        frame.options.timestamp = Some((value + 1, echo));
    }
    let built: Vec<Vec<u8>> = frames.iter().map(Tcp::build).collect();
    assert_eq!(batch(&mut script, &built), (4, 2));
    let data = script.read(&stream);
    assert!(data.len() == 400 && in_order(&data));
}

#[test]
fn the_packets_of_several_connections_may_alternate() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(tcpip::Local::Port(80), ListenOptions::default()).unwrap();
    let mut peers = Vec::new();
    let mut streams = Vec::new();
    for port in 0..3u16 {
        let mut peer = Peer::new(&format!("10.0.0.2:{}", 40_000 + port), "10.0.0.1:80");
        peer.open(&mut script);
        streams.push(tcpip_sim::now(tcpip_sim::now(listener.accept()).unwrap().accept()).unwrap());
        peers.push(peer);
    }
    let mut frames = Vec::new();
    for index in 0..5u32 {
        for peer in &peers {
            frames.push(piece(&script, peer, index * 200, 200, ACK).build());
        }
    }
    assert_eq!(batch(&mut script, &frames), (15, 3));
    for stream in &streams {
        let data = script.read(stream);
        assert!(data.len() == 1000 && in_order(&data));
    }
    // One acknowledgment for each connection.
    let mut acks = 0;
    while script.next_sent().is_some() {
        acks += 1;
    }
    assert_eq!(acks, 3);
}

#[test]
fn a_packet_with_a_wrong_checksum_is_left_out_of_its_run() {
    let (mut script, mut peer, stream) = established();
    let mut frames: Vec<Vec<u8>> = (0..5).map(|index| piece(&script, &peer, index * 100, 100, ACK).build()).collect();
    // A bit of the third packet's payload flips on the way.
    let last = frames[2].len() - 1;
    frames[2][last] ^= 0x10;
    assert_eq!(batch(&mut script, &frames), (5, 2), "what lies before it, and what lies behind it");
    assert_eq!(script.stack.stats().dropped(DropReason::TransportChecksum), 1);
    let acks = sent(&mut script, &mut peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].ack, peer.seq.wrapping_add(200));
    assert_eq!(acks[0].options.sack_blocks(), [(peer.seq.wrapping_add(300), peer.seq.wrapping_add(500))]);
    let data = script.read(&stream);
    assert!(data.len() == 200 && in_order(&data));
}

#[test]
fn a_joined_segment_is_no_longer_than_a_segment_can_be() {
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.wscale = Some(7));
    let frames: Vec<Vec<u8>> = (0..50).map(|index| piece(&script, &peer, index * 1460, 1460, ACK).build()).collect();
    // 44 packets are 64,240 bytes; one more would not fit a segment of 65,535.
    assert_eq!(batch(&mut script, &frames), (50, 2));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
    let data = script.read(&stream);
    assert!(data.len() == 73_000 && in_order(&data));
}

#[test]
fn frames_that_are_handed_over_are_joined_as_they_are() {
    let (mut script, mut peer, stream) = established();
    let frames: Vec<Bytes> = (0..6).map(|index| Bytes::from(piece(&script, &peer, index * 1400, 1400, ACK).build())).collect();
    let before = script.stack.stats().tcp();
    script.inject_all(frames.iter().cloned().map(Received::owned));
    let after = script.stack.stats().tcp();
    assert_eq!((after.packets_received - before.packets_received, after.segments_received - before.segments_received), (6, 1));
    assert_eq!(sent(&mut script, &mut peer).len(), 1);
    // Nothing was copied: what the application reads is the memory of the frames.
    let first = stream.try_recv().unwrap().unwrap();
    assert!(frames[0].as_ptr_range().contains(&first.as_ptr()));
    let mut data = first.to_vec();
    data.extend(script.read(&stream));
    assert!(data.len() == 8400 && in_order(&data));
    drop(first);
    assert_eq!(script.stack.memory_used(), 0);
}
