//! Watching an interface: what a capture sees, and the pcapng file that is written from it.

use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pcap_file::DataLink;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption;
use tcpip::capture::{Captured, Direction};
use tcpip::pcap::{Recorder, record};
use tcpip::wire::ethernet::{Address, Header, ethertype};
use tcpip::{Instant, Interface};
use tcpip_sim::Script;
use tcpip_sim::packet::{echo_request, in_frame, udp};

const OWN: Address = Address([2, 0, 0, 0, 0, 1]);
const PEER: Address = Address([2, 0, 0, 0, 0, 2]);

/// A packet for a host that the stack is not: it is dropped and nothing answers it.
fn for_another(len: usize) -> Vec<u8> {
    udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.77:9".parse().unwrap(), &vec![7u8; len - 28])
}

/// A packet of a pcapng file: when it was seen, its bytes, its flags, and how many packets
/// were missed before it.
type Written = (Duration, Vec<u8>, u32, u64);

/// The kind of link a pcapng file is of, and its packets.
fn packets(file: &[u8]) -> (DataLink, Vec<Written>) {
    let mut reader = PcapNgReader::new(file).unwrap();
    let mut packets = Vec::new();
    while let Some(block) = reader.next_block() {
        let (block, _) = block.unwrap();
        let Some(packet) = block.into_enhanced_packet() else { continue };
        assert_eq!((packet.interface_id, packet.original_len as usize), (0, packet.data.len()));
        let (mut flags, mut missed) = (0, 0);
        for option in &packet.options {
            match option {
                EnhancedPacketOption::Flags(value) => flags = *value,
                EnhancedPacketOption::DropCount(count) => missed = *count,
                other => panic!("an option nobody wrote: {other:?}"),
            }
        }
        packets.push((packet.timestamp, packet.data.to_vec(), flags, missed));
    }
    let interfaces = reader.interfaces();
    assert_eq!(interfaces.len(), 1);
    assert_eq!((interfaces[0].snaplen, interfaces[0].ts_resolution().to_u8()), (0, 9), "whole frames, times in nanoseconds");
    (interfaces[0].linktype, packets)
}

#[test]
fn a_capture_sees_what_arrives_and_what_leaves() {
    let mut script = Script::new();
    // Nobody watches: nothing is kept.
    script.inject(&echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"unseen"));
    while script.next_sent().is_some() {}
    assert_eq!(script.stack.memory_used(), 0);

    let capture = script.stack.capture(&script.interface).unwrap();
    let second = script.stack.capture(&script.interface).unwrap();
    assert!(!capture.is_ethernet());
    assert_eq!(capture.try_recv(), None);
    script.sleep(Duration::from_millis(5));
    let request = echo_request(Script::peer_v4(), Script::local_v4(), 1, 2, b"seen");
    script.inject(&request);
    script.sleep(Duration::from_millis(2));
    let (at, reply) = script.next_sent().unwrap();
    assert_eq!(at, Instant::from_millis(5), "the answer left at once");
    // What is dropped has arrived all the same.
    let stray = for_another(100);
    script.inject(&stray);
    script.collect();
    assert!(script.next_sent().is_none());

    let seen: Vec<Captured> = std::iter::from_fn(|| capture.try_recv()).collect();
    assert_eq!(seen, [
        Captured { at: Instant::from_millis(5), direction: Direction::In, frame: request.clone().into(), missed: 0 },
        Captured { at: Instant::from_millis(5), direction: Direction::Out, frame: reply.bytes.clone().into(), missed: 0 },
        Captured { at: Instant::from_millis(7), direction: Direction::In, frame: stray.clone().into(), missed: 0 },
    ]);
    assert_eq!((capture.missed(), script.stack.memory_used()), (0, (request.len() + reply.bytes.len() + stray.len() + 3 * 64) as u64), "the other capture has them too");
    // The other capture has seen the same; what it holds is given up with it.
    assert_eq!(second.try_recv().unwrap(), seen[0]);
    drop(second);
    assert_eq!(script.stack.memory_used(), 0);
    // A capture that is gone sees nothing more, and one that stays does.
    drop(capture);
    let capture = script.stack.capture(&script.interface).unwrap();
    script.inject(&stray);
    assert_eq!(capture.try_recv().unwrap().frame, stray);
    assert_eq!(capture.try_recv(), None);
}

/// Counts how often it is woken.
struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn whoever_waits_for_a_frame_is_woken_by_it() {
    let mut script = Script::new();
    let capture = script.stack.capture(&script.interface).unwrap();
    let mut next = pin!(capture.recv());
    let woken = Arc::new(Woken(AtomicUsize::new(0)));
    let waker = Waker::from(woken.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(next.as_mut().poll(&mut cx).is_pending());
    assert_eq!(woken.0.load(Ordering::Relaxed), 0);
    let stray = for_another(60);
    script.inject(&stray);
    assert_eq!(woken.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(captured) = next.as_mut().poll(&mut cx) else { panic!("a frame has arrived") };
    assert_eq!((captured.direction, &captured.frame[..]), (Direction::In, &stray[..]));
}

#[test]
fn a_capture_on_an_ethernet_interface_sees_frames() {
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false));
    script.sleep(Duration::from_secs(3));
    while script.next_sent().is_some() {}
    let capture = script.stack.capture(&script.interface).unwrap();
    assert!(capture.is_ethernet());
    // An echo request in a frame: the stack learns nothing from it about where its sender
    // is, and asks before it answers.
    let request = in_frame(OWN, PEER, &echo_request(Script::peer_v4(), Script::local_v4(), 1, 1, b"data"));
    script.inject(&request);
    script.collect();
    let seen: Vec<Captured> = std::iter::from_fn(|| capture.try_recv()).collect();
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[0].direction, &seen[0].frame[..]), (Direction::In, &request[..]));
    let header = Header::parse(&seen[1].frame).unwrap();
    assert_eq!((seen[1].direction, header.src), (Direction::Out, OWN));
    assert!(header.ethertype == ethertype::ARP || header.ethertype == ethertype::IPV4);
    let (_, sent) = script.next_sent().unwrap();
    assert_eq!(seen[1].frame, sent.bytes);
}

#[test]
fn a_capture_that_nobody_reads_misses_frames_and_says_how_many() {
    let mut script = Script::new();
    let capture = script.stack.capture(&script.interface).unwrap();
    let stray = for_another(1500);
    for _ in 0..3000 {
        script.inject(&stray);
    }
    // Four mebibytes of frames of 1500 bytes, each counted with 64 bytes more.
    let fit = (4usize << 20) / 1564;
    assert_eq!(fit, 2681);
    assert_eq!((capture.missed(), script.stack.memory_used()), (319, (fit * 1564) as u64));
    let mut seen = 0;
    while let Some(captured) = capture.try_recv() {
        assert_eq!(captured.missed, 0);
        seen += 1;
    }
    assert_eq!((seen, script.stack.memory_used()), (fit, 0));
    // The next frame that finds room tells of the ones before it that did not.
    script.inject(&stray);
    script.inject(&stray);
    assert_eq!(capture.try_recv().unwrap().missed, 319);
    assert_eq!(capture.try_recv().unwrap().missed, 0);
    assert_eq!(capture.missed(), 319);
}

#[test]
fn what_a_capture_sees_is_written_as_a_pcapng_file() {
    let mut script = Script::new();
    let capture = script.stack.capture(&script.interface).unwrap();
    let origin = Duration::from_secs(1_700_000_000);
    let mut recorder = Recorder::new(Vec::new(), &capture, origin).unwrap();
    script.sleep(Duration::from_micros(1_234_567));
    let request = echo_request(Script::peer_v6(), Script::local_v6(), 7, 1, b"what is written");
    script.inject(&request);
    script.collect();
    let (_, reply) = script.next_sent().unwrap();
    while let Some(captured) = capture.try_recv() {
        recorder.write(&captured).unwrap();
    }
    // One that tells of frames that were missed.
    let stray = for_another(1500);
    for _ in 0..2700 {
        script.inject(&stray);
    }
    while capture.try_recv().is_some() {}
    script.sleep(Duration::from_secs(1));
    script.inject(&stray);
    recorder.write(&capture.try_recv().unwrap()).unwrap();
    recorder.flush().unwrap();

    let (link, written) = packets(&recorder.into_inner());
    assert_eq!(link, DataLink::RAW);
    let at = origin + Duration::from_micros(1_234_567);
    assert_eq!(written, [(at, request, 1, 0), (at, reply.bytes, 2, 0), (at + Duration::from_secs(1), stray, 1, 19),]);
}

#[test]
fn the_file_of_an_ethernet_interface_holds_frames() {
    let mut script = Script::with(Interface::ethernet(OWN).conflict_detection(false));
    let capture = script.stack.capture(&script.interface).unwrap();
    let mut recorder = Recorder::new(Vec::new(), &capture, Duration::ZERO).unwrap();
    // What the interface says about its addresses when it takes them into use.
    script.sleep(Duration::from_secs(3));
    let mut sent = Vec::new();
    while let Some((at, frame)) = script.next_sent() {
        sent.push((Duration::from_nanos(at.as_nanos()), frame.bytes, 2, 0));
    }
    assert!(!sent.is_empty());
    while let Some(captured) = capture.try_recv() {
        recorder.write(&captured).unwrap();
    }
    let (link, written) = packets(&recorder.into_inner());
    assert_eq!(link, DataLink::ETHERNET);
    assert_eq!(written, sent);
}

/// A writer whose bytes can be looked at while someone else writes to it, and that takes
/// only so many.
#[derive(Clone)]
struct Shared {
    bytes: Arc<Mutex<Vec<u8>>>,
    room: usize,
}

impl io::Write for Shared {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut bytes = self.bytes.lock().unwrap();
        if bytes.len() + data.len() > self.room {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "no room"));
        }
        bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_capture_is_recorded_until_writing_fails() {
    let mut script = Script::new();
    let capture = script.stack.capture(&script.interface).unwrap();
    let file = Shared { bytes: Arc::default(), room: 1000 };
    let began = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut recording = pin!(record(capture, file.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(recording.as_mut().poll(&mut cx).is_pending());
    let (link, written) = packets(&file.bytes.lock().unwrap());
    assert_eq!((link, written.len()), (DataLink::RAW, 0), "the file has begun");

    let first = for_another(200);
    script.inject(&first);
    script.inject(&first);
    assert!(recording.as_mut().poll(&mut cx).is_pending());
    let (_, written) = packets(&file.bytes.lock().unwrap());
    assert_eq!(written.len(), 2);
    for (at, bytes, flags, missed) in written {
        assert_eq!((bytes, flags, missed), (first.clone(), 1, 0));
        // The time of the stack is zero, laid on the clock on the wall when recording began.
        assert!(at >= began && at < began + Duration::from_secs(60), "{at:?} against {began:?}");
    }
    // A frame the writer has no room for ends it.
    script.inject(&for_another(900));
    let Poll::Ready(error) = recording.as_mut().poll(&mut cx) else { panic!("writing has failed") };
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    // The capture went with the recording.
    script.inject(&first);
    assert_eq!(script.stack.memory_used(), 0);
}
