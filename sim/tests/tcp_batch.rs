//! Segments larger than a packet. Coming in: packets of one connection that follow one
//! another in a batch are handled as one segment, as if the device had joined them. Going
//! out: a device that cuts segments itself gets up to 64 KiB at once, and no connection
//! fills the queue of a device.

use bytes::Bytes;
use tcpip::tcp::Algorithm;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Interface, ListenOptions, Local, Offload, Received, TcpOptions, TcpStream};
use tcpip_sim::packet::{Segment, Sent, Tcp, Transport};
use tcpip_sim::{Peer, Script, now};
use xtun_wire::{Gso, GsoKind};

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
fn a_packet_with_a_wrong_checksum_says_nothing_about_the_window() {
    let (mut script, mut peer, stream) = established();
    let first = piece(&script, &peer, 0, 100, ACK).build();
    // The second says that the window is nearly closed, and a bit of its payload flips on
    // the way: what it says is not believed.
    let mut second = piece(&script, &peer, 100, 100, ACK | PSH);
    second.window = 7;
    let mut second = second.build();
    let last = second.len() - 1;
    second[last] ^= 0x10;
    assert_eq!(batch(&mut script, &[first, second]), (2, 1));
    assert_eq!(script.stack.stats().dropped(DropReason::TransportChecksum), 1);
    sent(&mut script, &mut peer);
    assert_eq!(stream.info().peer_window, 65_535);
    assert_eq!(script.read(&stream).len(), 100);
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

// Going out.

/// A connection through a device that cuts segments itself if `segments` says so, with Reno
/// and without pacing, and a send buffer that takes whatever these tests write.
fn sender(segments: bool, options: TcpOptions) -> (Script, Peer, TcpStream) {
    let offload = Offload { tcp_segments: segments, udp_segments: segments, checksum: true };
    let mut script = Script::with(Interface::ip().offload(offload));
    let connection = TcpOptions { congestion: Algorithm::Reno, pacing: false, send_buffer: (1 << 20, 4 << 20), ..options };
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection, ..ListenOptions::default() }).unwrap();
    let mut peer = Peer::v4(80);
    peer.sack = true;
    peer.wscale = Some(7);
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.listeners.push(listener);
    (script, peer, stream)
}

/// The packets the stack has handed to its device since the script last looked, each with
/// the segment it carries.
fn handed(script: &mut Script, peer: &mut Peer) -> Vec<(Sent, Segment)> {
    let mut packets = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        let Transport::Tcp(segment) = sent.parse().transport else { panic!("{sent:?}") };
        if segment.seq == peer.ack {
            peer.ack = peer.ack.wrapping_add(segment.seq_len());
        }
        packets.push((sent, segment));
    }
    packets
}

#[test]
fn a_device_that_cuts_segments_gets_them_whole() {
    let (mut script, mut peer, stream) = sender(true, TcpOptions::default());
    script.write(&stream, &vec![5u8; 30_000]);
    let packets = handed(&mut script, &mut peer);
    // The initial window in one piece: ten packets' worth, the headers once.
    assert_eq!(packets.len(), 1);
    let (sent, segment) = &packets[0];
    assert_eq!(segment.data.len(), 14_600);
    assert_eq!(sent.gso, Some(Gso { kind: GsoKind::Tcp4 { ecn: false }, segment_size: 1460, header_len: 40 }));
    assert!(sent.partial, "the device completes the checksums of the packets it cuts");
    assert_eq!((sent.bytes.len(), sent.pieces), (14_640, 1));
    assert_eq!(stream.info().in_flight, 14_600);
    // The window doubles. What is left is ten packets and a part of one: the part waits
    // for the packets before it to be acknowledged, as Nagle's algorithm has it.
    peer.send(&mut script, ACK, b"");
    let packets = handed(&mut script, &mut peer);
    assert_eq!(packets.iter().map(|(sent, segment)| (segment.data.len(), sent.gso.map(|gso| gso.segment_size))).collect::<Vec<_>>(), [(14_600, Some(1460))]);
    peer.send(&mut script, ACK, b"");
    let packets = handed(&mut script, &mut peer);
    assert_eq!(packets.iter().map(|(sent, segment)| (segment.data.len(), sent.gso)).collect::<Vec<_>>(), [(800, None)]);
    assert!(packets[0].1.flags.contains(PSH));
}

#[test]
fn the_end_of_what_was_written_goes_with_the_segment_when_nothing_holds_it_back() {
    let (mut script, mut peer, stream) = sender(true, TcpOptions { nodelay: true, ..TcpOptions::default() });
    script.write(&stream, &vec![5u8; 8000]);
    let packets = handed(&mut script, &mut peer);
    // Five packets and 700 bytes, as one segment.
    assert_eq!(packets.len(), 1);
    assert_eq!((packets[0].1.data.len(), packets[0].0.gso.map(|gso| gso.segment_size)), (8000, Some(1460)));
    assert!(packets[0].1.flags.contains(PSH));
}

#[test]
fn a_device_that_takes_packets_gets_packets() {
    let (mut script, mut peer, stream) = sender(false, TcpOptions::default());
    script.write(&stream, &vec![5u8; 30_000]);
    let packets = handed(&mut script, &mut peer);
    assert_eq!(packets.len(), 10);
    assert!(packets.iter().all(|(sent, segment)| segment.data.len() == 1460 && sent.gso.is_none() && sent.bytes.len() == 1500));
}

#[test]
fn what_is_lost_of_a_segment_goes_again_in_whole_packets() {
    let (mut script, mut peer, stream) = sender(true, TcpOptions::default());
    script.write(&stream, &vec![5u8; 14_600]);
    let first = handed(&mut script, &mut peer);
    assert_eq!(first.len(), 1);
    let base = first[0].1.seq;
    // The peer has everything but the first two packets of the ten.
    let mut report = peer.segment(&script, ACK, b"");
    report.ack = base;
    report.options.sack[0] = (base.wrapping_add(2920), base.wrapping_add(14_600));
    report.options.sack_count = 1;
    script.inject(&report.build());
    // The record of the segment is cut where the report begins, and what is missing goes
    // again as one segment of two packets: eight packets were delivered, so the window has
    // room for both.
    let again = handed(&mut script, &mut peer);
    assert_eq!(again.iter().map(|(sent, segment)| (segment.seq.wrapping_sub(base), segment.data.len(), sent.gso.map(|gso| gso.segment_size))).collect::<Vec<_>>(), [(0, 2920, Some(1460))]);
    let info = stream.info();
    assert_eq!((info.bytes_lost, info.recoveries, info.bytes_retransmitted), (2920, 1, 2920));
    let mut ack = peer.segment(&script, ACK, b"");
    ack.ack = base.wrapping_add(14_600);
    script.inject(&ack.build());
    assert_eq!(stream.info().in_flight, 0);
}

#[test]
fn a_timeout_sends_one_packet_of_a_segment_again() {
    let (mut script, mut peer, stream) = sender(true, TcpOptions::default());
    script.write(&stream, &vec![5u8; 14_600]);
    let first = handed(&mut script, &mut peer);
    // No probe on this connection: its peer has measured no round trip worth the name, so
    // the probe is due when the timeout is.
    script.sleep(std::time::Duration::from_millis(200));
    let again = handed(&mut script, &mut peer);
    assert_eq!(again.iter().map(|(sent, segment)| (segment.seq, segment.data.len(), sent.gso)).collect::<Vec<_>>().len(), 1);
    assert!(again[0].1.data.len() <= 1460 && again[0].0.gso.is_none(), "{:?}", again[0].1);
    let _ = (first, stream);
}

#[test]
fn data_in_more_pieces_than_a_packet_refers_to_goes_in_several_segments() {
    let (mut script, mut peer, stream) = sender(true, TcpOptions::default());
    // The window is full of one write; 1,100 writes of seven bytes wait behind it.
    script.write(&stream, &vec![5u8; 14_600]);
    assert_eq!(handed(&mut script, &mut peer).len(), 1);
    for _ in 0..1100 {
        let mut piece = Bytes::from_static(b"sevenby");
        assert_eq!(stream.try_send(&mut piece), Ok(7));
    }
    script.collect();
    assert!(handed(&mut script, &mut peer).is_empty());
    peer.send(&mut script, ACK, b"");
    let packets = handed(&mut script, &mut peer);
    // 1,022 pieces are 7,154 bytes: four whole packets of them go, in 835 pieces, the last
    // one cut. A packet follows; the 400 bytes behind it wait for an acknowledgment.
    assert_eq!(packets.iter().map(|(sent, segment)| (segment.data.len(), sent.pieces)).collect::<Vec<_>>(), [(5840, 835), (1460, 209)]);
    peer.send(&mut script, ACK, b"");
    let packets = handed(&mut script, &mut peer);
    assert_eq!(packets.iter().map(|(_, segment)| segment.data.len()).collect::<Vec<_>>(), [400]);
}

#[test]
fn a_connection_does_not_fill_the_queue_of_its_device() {
    // A connection with a round trip of 100 ms: its rate is far below two packets a
    // millisecond.
    let mut script = Script::new();
    let connection = TcpOptions { congestion: Algorithm::Reno, pacing: false, send_buffer: (1 << 20, 4 << 20), ..TcpOptions::default() };
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { connection, ..ListenOptions::default() }).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, Flags::SYN, b"");
    peer.expect(&mut script);
    script.sleep(std::time::Duration::from_millis(100));
    peer.send(&mut script, ACK, b"");
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    // Ten packets may go by the window. Nobody takes packets from the port: after two the
    // connection waits.
    let mut data = Bytes::from(vec![5u8; 30_000]);
    assert_eq!(stream.try_send(&mut data), Ok(30_000));
    assert_eq!(script.port.waiting(), 2);
    assert_eq!(stream.info().in_flight, 2920);
    // The device takes them, and the connection goes on until the window is full.
    script.collect();
    let packets = handed(&mut script, &mut peer);
    assert_eq!(packets.len(), 10);
    assert_eq!((script.port.waiting(), stream.info().in_flight), (0, 14_600));
}
