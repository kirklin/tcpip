//! What routers say about the packets of a connection: errors that the connection takes
//! note of and goes on (RFC 9293, section 3.9.2.2), and the size of the packets a path
//! takes (RFC 1191, RFC 8201).

use std::net::IpAddr;
use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::wire::{icmpv4, icmpv6, protocol};
use tcpip::{DropReason, Error, Interface, ListenOptions, Local, Offload, TcpOptions, TcpStream};
use tcpip_sim::packet::{self, Ip, Segment, Sent, Transport};
use tcpip_sim::{Peer, Script, now, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;

fn router() -> IpAddr {
    "10.0.0.9".parse().unwrap()
}

/// The error a router sends about a packet of the stack: it quotes the IP header and the
/// eight bytes behind it.
fn about(sent: &Sent, message: icmpv4::Message) -> Vec<u8> {
    packet::icmpv4(&Ip::new(router(), Script::local_v4(), protocol::ICMP), message, &sent.bytes[..28])
}

fn unreachable(code: u8) -> icmpv4::Message {
    icmpv4::Message::DestinationUnreachable { code, mtu: 0 }
}

/// An established connection with one segment of data on its way, and that segment as the
/// stack handed it to its device.
fn sending() -> (Script, Peer, TcpStream, Sent) {
    let (mut script, peer, stream) = Script::established();
    script.write(&stream, &[5u8; 1460]);
    let (_, sent) = script.next_sent().unwrap();
    (script, peer, stream, sent)
}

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

#[test]
fn must_54_shld_25_must_56_a_router_that_cannot_deliver_is_noted_and_the_connection_goes_on() {
    for (message, told) in [
        (unreachable(icmpv4::unreachable::NETWORK), Error::NetworkUnreachable),
        (unreachable(icmpv4::unreachable::HOST), Error::HostUnreachable),
        // The source route failed.
        (unreachable(5), Error::HostUnreachable),
        (icmpv4::Message::TimeExceeded { code: icmpv4::time_exceeded::HOPS }, Error::HostUnreachable),
        (icmpv4::Message::ParameterProblem { code: 0, pointer: 1 }, Error::HostUnreachable),
    ] {
        let (mut script, mut peer, stream, sent) = sending();
        assert_eq!(stream.take_error(), None);
        script.inject(&about(&sent, message));
        // The application can ask what was said; it is told once.
        assert_eq!(stream.take_error(), Some(told), "{message:?}");
        assert_eq!(stream.take_error(), None);
        assert_eq!(stream.info().state, State::Established);
        assert_eq!(script.stack.stats().dropped(DropReason::IcmpUnmatched), 0);
        // The connection works as before.
        peer.ack = peer.ack.wrapping_add(1460);
        peer.send(&mut script, ACK | Flags::PSH, b"still here");
        assert_eq!(script.read(&stream), b"still here");
        assert_eq!(stream.info().in_flight, 0);
    }
}

#[test]
fn shld_20_an_application_that_does_not_ask_is_told_nothing() {
    let (mut script, mut peer, stream, sent) = sending();
    script.inject(&about(&sent, unreachable(icmpv4::unreachable::HOST)));
    // Reading and writing go on as if nothing had been said: what a router reports reaches
    // only the application that asks for it.
    peer.ack = peer.ack.wrapping_add(1460);
    peer.send(&mut script, ACK | Flags::PSH, b"data");
    assert_eq!(script.read(&stream), b"data");
    script.write(&stream, b"more");
    assert_eq!(data(&mut script, &mut peer)[0].data, b"more");
    // It is kept for when the application does ask.
    assert_eq!(stream.take_error(), Some(Error::HostUnreachable));
}

#[test]
fn shld_26_a_destination_that_takes_no_connection_ends_the_handshake() {
    let mut script = Script::new();
    let connect = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default());
    let stream = connect.into_stream().unwrap();
    script.collect();
    let (_, syn) = script.next_sent().unwrap();
    script.inject(&about(&syn, unreachable(icmpv4::unreachable::PORT)));
    assert_eq!(poll_once(std::future::poll_fn(|cx| stream.poll_established(cx))), Some(Err(Error::ConnectionRefused)));
    assert_eq!(stream.info().state, State::Closed);
    script.sleep(Duration::from_secs(5));
    script.expect_nothing();
    // On a connection that is set up the same error is a hint and no more (RFC 5927).
    let (mut script, _peer, stream, sent) = sending();
    script.inject(&about(&sent, unreachable(icmpv4::unreachable::PORT)));
    assert_eq!((stream.info().state, stream.take_error()), (State::Established, Some(Error::PortUnreachable)));
}

#[test]
fn a_handshake_that_a_router_cannot_deliver_goes_on_and_fails_with_what_the_router_said() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let (_, syn) = script.next_sent().unwrap();
    script.inject(&about(&syn, unreachable(icmpv4::unreachable::HOST)));
    assert_eq!(stream.info().state, State::SynSent);
    // The SYN goes again as if nothing had been said.
    script.sleep(Duration::from_secs(1));
    assert!(script.next_sent().is_some());
    // When the connection gives up, the reason it gives is the router's.
    script.sleep(Duration::from_secs(300));
    assert_eq!(poll_once(std::future::poll_fn(|cx| stream.poll_established(cx))), Some(Err(Error::HostUnreachable)));
}

#[test]
fn must_55_source_quench_is_passed_over() {
    let (mut script, _peer, stream, sent) = sending();
    let window = stream.info().congestion_window;
    // Type 4, code 0, four unused bytes, the quote.
    let quench = packet::icmpv4(&Ip::new(router(), Script::local_v4(), protocol::ICMP), icmpv4::Message::Other { kind: 4, code: 0, rest: [0; 4] }, &sent.bytes[..28]);
    script.inject(&quench);
    let info = stream.info();
    assert_eq!((info.state, info.congestion_window, stream.take_error()), (State::Established, window, None));
    assert_eq!(script.stack.stats().dropped(DropReason::IcmpIgnored), 1);
    script.expect_nothing();
}

#[test]
fn an_error_that_quotes_nothing_on_its_way_is_not_believed() {
    let (mut script, _peer, stream, sent) = sending();
    // The sequence number of the quote is not one the connection has outstanding.
    let mut forged = sent.clone();
    forged.bytes[24..28].copy_from_slice(&[9, 9, 9, 9]);
    script.inject(&about(&forged, unreachable(icmpv4::unreachable::HOST)));
    script.inject(&about(&forged, icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu: 600 }));
    // Nor is one about a connection that does not exist.
    let mut other = sent.clone();
    other.bytes[20..22].copy_from_slice(&81u16.to_be_bytes());
    script.inject(&about(&other, unreachable(icmpv4::unreachable::HOST)));
    assert_eq!((stream.take_error(), stream.info().path_mtu), (None, 1500));
    assert_eq!(script.stack.stats().dropped(DropReason::IcmpUnmatched), 3);
    // Once the data is acknowledged, an error about it comes too late as well.
    let (mut script, mut peer, stream, sent) = sending();
    peer.ack = peer.ack.wrapping_add(1460);
    peer.send(&mut script, ACK, b"");
    script.inject(&about(&sent, unreachable(icmpv4::unreachable::HOST)));
    assert_eq!(stream.take_error(), None);
}

// The size of the packets a path takes.

fn too_big(mtu: u16) -> icmpv4::Message {
    icmpv4::Message::DestinationUnreachable { code: icmpv4::unreachable::FRAGMENTATION_NEEDED, mtu }
}

#[test]
fn shld_6_a_packet_that_is_too_big_for_the_path_goes_again_in_smaller_ones() {
    let (mut script, mut peer, stream) = Script::established();
    let base = peer.ack;
    script.write(&stream, &[5u8; 4380]);
    let (_, first) = script.next_sent().unwrap();
    while script.next_sent().is_some() {}
    let window = stream.info().congestion_window;
    assert_eq!((stream.info().mss, stream.info().path_mtu), (1460, 1500));
    script.inject(&about(&first, too_big(1200)));
    // Everything that was on its way in packets of the old size, in packets of the new.
    let again = data(&mut script, &mut peer);
    assert_eq!(again.iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1160, 1160, 1160, 900]);
    assert_eq!(again[0].seq, base);
    let info = stream.info();
    assert_eq!((info.mss, info.path_mtu, info.congestion_window, info.slow_start_threshold), (1160, 1200, window, u32::MAX));
    assert_eq!((info.timeouts, info.recoveries, stream.take_error()), (0, 0, None));
    // A router that names a larger size than the connection uses changes nothing.
    script.inject(&about(&first, too_big(1400)));
    assert_eq!(stream.info().path_mtu, 1200);
    data(&mut script, &mut peer);
    // The stack remembers the path: the next connection to the same place starts with
    // what was learned, while its SYN still tells what this end can take.
    let next = script.stack.tcp_connect(None, "10.0.0.2:8081".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut other = Peer::new("10.0.0.2:8081", &next.local_addr().unwrap().to_string());
    assert_eq!(other.take(&mut script).options.mss, Some(1460));
    assert_eq!((next.info().mss, next.info().path_mtu), (1160, 1200));
    // To another place the path is as wide as the interface.
    let elsewhere = script.stack.tcp_connect(None, "10.0.0.3:8081".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(elsewhere.info().path_mtu, 1500);
    // Ten minutes later nothing is remembered any more.
    script.sleep(Duration::from_secs(600));
    let later = script.stack.tcp_connect(None, "10.0.0.2:8082".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(later.info().path_mtu, 1500);
}

#[test]
fn a_packet_too_big_after_duplicate_acknowledgments_sends_everything_again() {
    let (mut script, mut peer, stream) = Script::established();
    let base = peer.ack;
    script.write(&stream, &[5u8; 4380]);
    let (_, first) = script.next_sent().unwrap();
    while script.next_sent().is_some() {}
    // A peer that reports nothing but duplicates tells of two packets beyond a gap.
    for _ in 0..2 {
        peer.send(&mut script, ACK, b"");
    }
    script.expect_nothing();
    script.inject(&about(&first, too_big(1200)));
    let again = data(&mut script, &mut peer);
    assert_eq!(again.iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1160, 1160, 1160, 900]);
    assert_eq!(again[0].seq, base);
    // What is on its way is what went again: the duplicates stood for packets of the old
    // size, which count as lost now.
    let info = stream.info();
    assert_eq!((info.mss, info.in_flight, info.timeouts, info.recoveries), (1160, 4380, 0, 0));
    peer.send(&mut script, ACK, b"");
    assert_eq!((stream.info().in_flight, stream.info().send_queued), (0, 0));
}

#[test]
fn what_goes_again_in_smaller_packets_into_a_closed_window_is_one_packet() {
    // A device that takes segments of 64 KiB.
    let offload = Offload { tcp_segments: true, udp_segments: false, checksum: true };
    let mut script = Script::with(Interface::ip().offload(offload));
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    let base = peer.ack;
    script.write(&stream, &[5u8; 14_600]);
    let (_, first) = script.next_sent().unwrap();
    while script.next_sent().is_some() {}
    // The peer takes nothing and closes its window; a router says the packets are too big.
    peer.window = 0;
    peer.send(&mut script, ACK, b"");
    script.inject(&about(&first, too_big(1400)));
    let again = data(&mut script, &mut peer);
    assert_eq!(again.iter().map(|segment| (segment.seq, segment.data.len())).collect::<Vec<_>>(), [(base, 1360)]);
}

#[test]
fn a_router_that_names_no_size_means_the_next_one_down() {
    let (mut script, _peer, stream) = Script::established();
    script.write(&stream, &[5u8; 1460]);
    let (_, first) = script.next_sent().unwrap();
    // A router older than RFC 1191: the packet was 1500 bytes long, links of 1492 are the
    // next that exist.
    script.inject(&about(&first, too_big(0)));
    assert_eq!((stream.info().path_mtu, stream.info().mss), (1492, 1452));
    // No path takes less than 68 bytes, whatever a router says.
    let (_, again) = script.next_sent().unwrap();
    script.inject(&about(&again, too_big(40)));
    assert_eq!(stream.info().path_mtu, 68);
    assert_eq!(stream.info().mss, 48, "the smallest segments a connection sends");
}

#[test]
fn a_packet_too_big_for_an_ipv6_path() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v6(80);
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.write(&stream, &[5u8; 1440]);
    let (_, first) = script.next_sent().unwrap();
    let from = Ip::new("fd00::9".parse().unwrap(), Script::local_v6(), protocol::ICMPV6);
    let error = |mtu: u32| packet::icmpv6(&from, icmpv6::Message::PacketTooBig { mtu }, &first.bytes[..48]);
    script.inject(&error(1300));
    assert_eq!((stream.info().path_mtu, stream.info().mss), (1300, 1240));
    let again = data(&mut script, &mut peer);
    assert_eq!(again.iter().map(|segment| segment.data.len()).collect::<Vec<_>>(), [1240, 200]);
    // No IPv6 path takes less than 1280 bytes.
    let (mut script, _peer, stream) = (script, peer, stream);
    script.write(&stream, &[5u8; 100]);
    let Some((_, more)) = script.next_sent() else { return };
    let error = packet::icmpv6(&from, icmpv6::Message::PacketTooBig { mtu: 600 }, &more.bytes[..48]);
    script.inject(&error);
    assert_eq!(stream.info().path_mtu, 1280);
}

// Paths that say nothing: probing (RFC 4821).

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
fn what_a_router_said_is_tested_again_after_ten_minutes() {
    let options = TcpOptions { congestion: tcpip::tcp::Algorithm::Reno, pacing: false, send_buffer: (1 << 20, 4 << 20), ..TcpOptions::default() };
    let (mut script, mut peer, stream) = Script::established_with(ListenOptions { connection: options, ..ListenOptions::default() }, |peer| {
        peer.sack = true;
        peer.wscale = Some(7);
    });
    script.write(&stream, &vec![5u8; 50_000]);
    let (_, first) = script.next_sent().unwrap();
    script.inject(&about(&first, too_big(1200)));
    let mut path = Path { mtu: 1500, sack: true, ahead: Vec::new(), vanished: 0, delivered: 0 };
    while script.next_sent().is_some() {}
    // The data of the first window was dropped at the router: it goes again when its timer
    // runs out, in packets of the size the router named.
    for _ in 0..2000 {
        path.carry(&mut script, &mut peer);
        script.sleep(Duration::from_millis(5));
    }
    assert_eq!((stream.info().path_mtu, stream.info().send_queued), (1200, 0));
    // Ten minutes on, the link that was narrow may be gone: the connection probes.
    script.sleep(Duration::from_secs(600));
    script.write(&stream, &vec![5u8; 300_000]);
    for _ in 0..40_000 {
        path.carry(&mut script, &mut peer);
        if stream.info().send_queued == 0 && stream.info().in_flight == 0 {
            break;
        }
        script.sleep(Duration::from_millis(5));
    }
    assert_eq!((stream.info().path_mtu, path.vanished), (1500, 0), "{:?}", stream.info());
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
    let _ = (SYN, Transport::Other);
}
