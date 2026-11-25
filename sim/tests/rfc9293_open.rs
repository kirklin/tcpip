//! RFC 9293, appendix B: the requirements on options, checksums, the MSS, initial sequence
//! numbers and the opening of connections. Every test is named after the requirement it
//! checks.

use std::future::poll_fn;
use std::time::Duration;

use tcpip::tcp::State;
use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, Interface, ListenOptions, Local, TcpOptions, TcpStream};
use tcpip_sim::packet::{Segment, Tcp};
use tcpip_sim::{Peer, Script, now, poll_once};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;
const RST: Flags = Flags::RST;
const PSH: Flags = Flags::PSH;

/// Opens a connection to port 80 of a stack that listens there, with a SYN whose options are
/// the bytes `options`.
fn open_with(script: &mut Script, peer: &mut Peer, options: &[u8]) -> (Segment, TcpStream) {
    if script.listeners.is_empty() {
        let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
        script.listeners.push(listener);
    }
    let mut syn = peer.segment(script, SYN, b"");
    syn.raw_options = Some(options.to_vec());
    script.inject(&syn.build());
    peer.seq += 1;
    let answer = peer.expect(script);
    assert_eq!(answer.flags, SYN | ACK);
    peer.send(script, ACK, b"");
    let stream = now(now(script.listeners[0].accept()).unwrap().accept()).unwrap();
    (answer, stream)
}

/// The sizes of the segments the stack sends for `len` bytes that are written at once, on a
/// stream that holds nothing back.
fn segment_sizes(script: &mut Script, stream: &TcpStream, len: usize) -> Vec<usize> {
    stream.set_nodelay(true).unwrap();
    script.write(stream, &vec![7u8; len]);
    let mut sizes = Vec::new();
    while let Some((_, sent)) = script.next_sent() {
        let tcpip_sim::packet::Transport::Tcp(segment) = sent.parse().transport else { panic!() };
        sizes.push(segment.data.len());
    }
    sizes
}

/// Walks the options of a header the stack wrote: every option but the end and the
/// no-operation says how long it is and fits, and nothing but zeros follows the end.
fn well_formed(options: &[u8]) {
    assert_eq!(options.len() % 4, 0, "{options:?}");
    let mut at = 0;
    while at < options.len() {
        match options[at] {
            0 => {
                assert!(options[at..].iter().all(|byte| *byte == 0), "something other than zeros behind the end of {options:?}");
                return;
            }
            1 => at += 1,
            _ => {
                let len = usize::from(options[at + 1]);
                assert!(len >= 2 && at + len <= options.len(), "an option of length {len} at {at} of {options:?}");
                at += len;
            }
        }
    }
}

#[test]
fn must_2_the_sender_computes_the_checksum() {
    // Reading a segment back checks its checksum: a wrong one fails the script.
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"some data");
    assert_eq!(peer.expect(&mut script).data, b"some data");
    let mut peer6 = Peer::v6(80);
    peer6.send(&mut script, SYN, b"");
    assert_eq!(peer6.expect(&mut script).flags, SYN | ACK);
}

#[test]
fn must_3_the_receiver_checks_the_checksum() {
    let (mut script, mut peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"corrupted on the way");
    segment.checksum_error = 1;
    script.inject(&segment.build());
    script.expect_nothing();
    assert_eq!(stream.try_recv().err(), Some(Error::WouldBlock));
    assert_eq!(script.stack.stats().dropped(DropReason::TransportChecksum), 1);
    // The same bytes with the right checksum are taken.
    peer.send(&mut script, ACK | PSH, b"corrupted on the way");
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(script.read(&stream), b"corrupted on the way");
}

#[test]
fn must_4_the_mandatory_options_are_supported() {
    // A no-operation, the MSS and the end of the list.
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    let (_, stream) = open_with(&mut script, &mut peer, &[1, 2, 4, 0x05, 0x78, 0, 0, 0]);
    assert_eq!(stream.info().mss, 1400);
    assert_eq!(segment_sizes(&mut script, &stream,3000), [1400, 1400, 200]);
}

#[test]
fn must_5_options_are_taken_in_any_segment() {
    let (mut script, mut peer, stream) = Script::established();
    let mut segment = peer.segment(&script, ACK | PSH, b"data behind options");
    segment.raw_options = Some(vec![1, 1, 253, 4, 0xab, 0xcd, 1, 0]);
    script.inject(&segment.build());
    peer.seq += 19;
    assert_eq!(peer.expect(&mut script).ack, peer.seq);
    assert_eq!(script.read(&stream), b"data behind options");
    assert_eq!(script.stack.stats().dropped_total(), 0);
}

#[test]
fn must_6_unsupported_options_are_ignored() {
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    // An option of a kind nobody has assigned, then the MSS.
    let (answer, stream) = open_with(&mut script, &mut peer, &[254, 6, 1, 2, 3, 4, 2, 4, 0x05, 0x78, 1, 1]);
    assert_eq!(stream.info().mss, 1400);
    well_formed(&answer.raw_options);
    assert_eq!(answer.options.mss, Some(1460));
}

#[test]
fn must_7_an_illegal_option_length_does_no_harm() {
    // A length of zero: what stands before it counts, the rest is not read.
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    let (_, stream) = open_with(&mut script, &mut peer, &[2, 4, 0x05, 0x78, 3, 0, 9, 0]);
    assert_eq!(stream.info().mss, 1400);
    // A length beyond the header.
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    let (answer, stream) = open_with(&mut script, &mut peer, &[2, 4, 0x05, 0x78, 8, 10, 0, 0]);
    assert_eq!(stream.info().mss, 1400);
    assert_eq!(answer.options.timestamp, None, "timestamps that were cut short were not offered");
    // The same in a data segment: the data is taken.
    let mut segment = peer.segment(&script, ACK | PSH, b"data");
    segment.raw_options = Some(vec![5, 200, 0, 0]);
    script.inject(&segment.build());
    peer.seq += 4;
    peer.expect(&mut script);
    assert_eq!(script.read(&stream), b"data");
    let mut segment = peer.segment(&script, ACK | PSH, b"more");
    segment.raw_options = Some(vec![8, 1, 0, 0]);
    script.inject(&segment.build());
    peer.seq += 4;
    peer.expect(&mut script);
    assert_eq!(script.read(&stream), b"more");
}

#[test]
fn must_64_options_are_read_wherever_they_lie() {
    // The MSS at offsets one, two and three of a word.
    for options in [[1, 2, 4, 0x05, 0x78, 1, 1, 1], [1, 1, 2, 4, 0x05, 0x78, 1, 1], [1, 1, 1, 2, 4, 0x05, 0x78, 0]] {
        let mut script = Script::new();
        let mut peer = Peer::v4(80);
        let (_, stream) = open_with(&mut script, &mut peer, &options);
        assert_eq!(stream.info().mss, 1400, "{options:?}");
    }
}

/// The headers the stack writes in a connection with every option: its SYN, its answer to a
/// SYN, a data segment and an acknowledgment with SACK blocks.
fn headers_with_everything() -> Vec<Segment> {
    let mut headers = Vec::new();
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    headers.push(peer.expect(&mut script));

    let (mut script, mut peer, stream) = Script::established_with(ListenOptions::default(), |peer| {
        peer.wscale = Some(5);
        peer.sack = true;
        peer.timestamps = true;
    });
    let mut again = peer.clone();
    again.addr.set_port(40_001);
    again.seq = 5000;
    again.send(&mut script, SYN, b"");
    headers.push(again.expect(&mut script));
    script.write(&stream, b"data");
    headers.push(peer.expect(&mut script));
    // Data behind a gap is reported in a SACK block.
    peer.seq += 100;
    peer.send(&mut script, ACK, b"behind a gap");
    headers.push(peer.expect(&mut script));
    assert_eq!(headers[3].options.sack_count, 1);
    headers
}

#[test]
fn must_68_every_option_but_end_and_no_operation_has_its_length() {
    for header in headers_with_everything() {
        well_formed(&header.raw_options);
        assert!(!header.raw_options.is_empty());
    }
}

#[test]
fn must_69_headers_are_filled_up_to_a_word() {
    // The stack fills its headers with no-operations, which are options: no byte of a header
    // is left that is neither an option nor zero.
    for header in headers_with_everything() {
        well_formed(&header.raw_options);
        assert_eq!((20 + header.raw_options.len()) % 4, 0);
    }
}

#[test]
fn must_14_the_mss_option_is_sent_and_received() {
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    peer.mss = Some(1000);
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let answer = peer.open(&mut script);
    assert_eq!(answer.options.mss, Some(1460));
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    assert_eq!(segment_sizes(&mut script, &stream,2500), [1000, 1000, 500]);
    // And on a connection the stack opens.
    let stream = script.stack.tcp_connect(None, "10.0.0.2:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:8080", &stream.local_addr().unwrap().to_string());
    peer.mss = Some(700);
    assert_eq!(peer.take(&mut script).options.mss, Some(1460));
    assert_eq!(segment_sizes(&mut script, &stream,1500), [700, 700, 100]);
}

#[test]
fn must_15_the_send_mss_defaults_to_536_and_1220() {
    let mut script = Script::new();
    let mut peer = Peer::v4(80);
    peer.mss = None;
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    assert_eq!(segment_sizes(&mut script, &stream,1200), [536, 536, 128]);
    let mut peer = Peer::v6(80);
    peer.mss = None;
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    assert_eq!(segment_sizes(&mut script, &stream,2500), [1220, 1220, 60]);
}

#[test]
fn must_16_the_effective_send_size_is_worked_out() {
    // What the peer takes, less the options every segment carries.
    let (mut script, _peer, stream) = Script::established_with(ListenOptions::default(), |peer| peer.timestamps = true);
    assert_eq!(stream.info().mss, 1448);
    assert_eq!(segment_sizes(&mut script, &stream,3000), [1448, 1448, 104]);
    // What the interface carries, when that is less than what the peer takes.
    let mut script = Script::with(Interface::ip().mtu(1000));
    let mut peer = Peer::v4(80);
    let (_, stream) = open_with(&mut script, &mut peer, &[2, 4, 0x05, 0xb4]);
    assert_eq!(segment_sizes(&mut script, &stream,2000), [960, 960, 80]);
    // What the application asks for, when that is less than both.
    let mut script = Script::new();
    let options = ListenOptions { connection: TcpOptions { max_segment: Some(300), ..TcpOptions::default() }, ..ListenOptions::default() };
    script.listeners.push(script.stack.tcp_listen(Local::Port(80), options).unwrap());
    let mut peer = Peer::v4(80);
    let (answer, stream) = open_with(&mut script, &mut peer, &[2, 4, 0x05, 0xb4]);
    assert_eq!(answer.options.mss, Some(300));
    assert_eq!(segment_sizes(&mut script, &stream,700), [300, 300, 100]);
}

#[test]
fn must_65_the_mss_is_not_sent_outside_a_syn() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, b"data");
    assert_eq!(peer.expect(&mut script).options.mss, None);
    peer.send(&mut script, ACK | PSH, b"data");
    assert_eq!(peer.expect(&mut script).options.mss, None);
    stream.try_shutdown().unwrap();
    script.collect();
    let fin = peer.expect(&mut script);
    assert!(fin.flags.contains(Flags::FIN));
    assert_eq!(fin.options.mss, None);
}

#[test]
fn must_67_the_mss_is_what_the_interface_takes() {
    let mut script = Script::with(Interface::ip().mtu(1400));
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).options.mss, Some(1360), "1400 less the IPv4 and TCP headers");
    let mut peer = Peer::v6(80);
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).options.mss, Some(1340), "1400 less the IPv6 and TCP headers");
    let stream = script.stack.tcp_connect(None, "[fd00::9]:8080".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("[fd00::9]:8080", &stream.local_addr().unwrap().to_string());
    assert_eq!(peer.expect(&mut script).options.mss, Some(1340));
}

#[test]
fn shld_5_the_mss_option_is_sent_unless_it_is_the_default() {
    // The stack sends it in every SYN, see MAY-3; here for an MSS that is not the default.
    let mut script = Script::new();
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    for mut peer in [Peer::v4(80), Peer::v6(80)] {
        peer.send(&mut script, SYN, b"");
        let mss = peer.expect(&mut script).options.mss.unwrap();
        assert!(mss != 536 && mss != 1220);
    }
}

#[test]
fn may_3_the_mss_option_is_sent_always() {
    // An interface whose MSS is the default of IPv4.
    let mut script = Script::with(Interface::ip().mtu(576));
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).options.mss, Some(536));
}

/// The sequence number of the SYN of a connection from port 5000 of a stack with `seed` to
/// `remote`, opened at the moment `at`.
fn isn(seed: u8, remote: &str, at: Duration) -> u32 {
    let mut script = Script::with_seed([seed; 32], Interface::ip());
    script.sleep(at);
    let _stream = script.stack.tcp_connect(Some("10.0.0.1:5000".parse().unwrap()), remote.parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new(remote, "10.0.0.1:5000");
    peer.expect(&mut script).seq
}

#[test]
fn must_8_the_initial_sequence_number_follows_a_clock() {
    // The same two ends a second apart: the clock ticks every four microseconds.
    let first = isn(1, "10.0.0.2:80", Duration::from_secs(10));
    let second = isn(1, "10.0.0.2:80", Duration::from_secs(11));
    assert_eq!(second.wrapping_sub(first), 250_000);
    // In one stack, a connection that follows another between the same ends starts later.
    let mut script = Script::new();
    let remote = "10.0.0.2:80".parse().unwrap();
    let local = Some("10.0.0.1:5000".parse().unwrap());
    let stream = script.stack.tcp_connect(local, remote, TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:80", "10.0.0.1:5000");
    let first = peer.expect(&mut script).seq;
    stream.abort();
    drop(stream);
    script.sleep(Duration::from_millis(8));
    let _stream = script.stack.tcp_connect(local, remote, TcpOptions::default()).into_stream().unwrap();
    script.collect();
    assert_eq!(peer.expect(&mut script).seq.wrapping_sub(first), 2000);
}

#[test]
fn shld_1_the_initial_sequence_number_depends_on_the_two_ends() {
    let at = Duration::from_secs(10);
    let numbers = [isn(1, "10.0.0.2:80", at), isn(1, "10.0.0.2:81", at), isn(1, "10.0.0.3:80", at)];
    for (index, number) in numbers.iter().enumerate() {
        for other in &numbers[index + 1..] {
            // Far more apart than the clock moves in any time a test could take.
            assert!(number.wrapping_sub(*other).min(other.wrapping_sub(*number)) > 1_000_000, "{numbers:?}");
        }
    }
}

#[test]
fn must_9_the_initial_sequence_number_cannot_be_worked_out_from_outside() {
    // Without the seed of the stack the number cannot be told: another seed gives another.
    let at = Duration::from_secs(10);
    assert_ne!(isn(1, "10.0.0.2:80", at), isn(2, "10.0.0.2:80", at));
    assert_eq!(isn(1, "10.0.0.2:80", at), isn(1, "10.0.0.2:80", at));
}

#[test]
fn must_10_both_ends_may_open_at_once() {
    let mut script = Script::new();
    let stream = script.stack.tcp_connect(Some("10.0.0.1:5000".parse().unwrap()), "10.0.0.2:6000".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:6000", "10.0.0.1:5000");
    let syn = peer.expect(&mut script);
    assert_eq!(syn.flags, SYN);
    // The peer's SYN crosses the stack's: it acknowledges nothing.
    peer.send(&mut script, SYN, b"");
    assert_eq!(stream.info().state, State::SynReceived);
    let answer = peer.expect(&mut script);
    assert_eq!((answer.flags, answer.seq, answer.ack), (SYN | ACK, syn.seq, 1001));
    assert!(poll_once(poll_fn(|cx| stream.poll_established(cx))).is_none());
    // The peer's answer to the stack's SYN: its own SYN again, with the acknowledgment.
    peer.seq = 1000;
    peer.send(&mut script, SYN | ACK, b"");
    assert_eq!(stream.info().state, State::Established);
    now(poll_fn(|cx| stream.poll_established(cx))).unwrap();
    script.expect_nothing();
    script.write(&stream, b"open at both ends");
    assert_eq!(peer.expect(&mut script).data, b"open at both ends");
}

#[test]
fn must_11_a_reset_ends_a_half_open_connection_as_it_began() {
    // Begun by a listener: the connection is gone and the listener listens on.
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.send(&mut script, SYN, b"");
    peer.expect(&mut script);
    assert_eq!(script.stack.connection_count(), 1);
    peer.send(&mut script, RST, b"");
    assert_eq!(script.stack.connection_count(), 0);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock), "the application never hears of it");
    let mut peer = Peer::v4(80);
    peer.seq = 9000;
    peer.open(&mut script);
    let _incoming = listener.try_accept().unwrap();

    // Begun by the application: the application is told that the connection was refused.
    let stream = script.stack.tcp_connect(Some("10.0.0.1:5000".parse().unwrap()), "10.0.0.2:6000".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut peer = Peer::new("10.0.0.2:6000", "10.0.0.1:5000");
    peer.expect(&mut script);
    peer.send(&mut script, SYN, b"");
    peer.expect(&mut script);
    assert_eq!(stream.info().state, State::SynReceived);
    peer.send(&mut script, RST, b"");
    assert_eq!(now(poll_fn(|cx| stream.poll_established(cx))).err(), Some(Error::ConnectionRefused));
}

#[test]
fn must_41_a_listener_does_not_get_in_the_way_of_others() {
    let mut script = Script::new();
    let port = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let other = script.stack.tcp_listen(Local::Port(81), ListenOptions::default()).unwrap();
    // A connection the stack opens from the port a listener is bound to.
    let stream = script.stack.tcp_connect(Some("10.0.0.1:80".parse().unwrap()), "10.0.0.2:6000".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let mut outgoing = Peer::new("10.0.0.2:6000", "10.0.0.1:80");
    outgoing.take(&mut script);
    assert_eq!(stream.info().state, State::Established);
    let mut taken = Vec::new();
    for (listener, number) in [(&port, 80), (&other, 81)] {
        let mut peer = Peer::v4(number);
        peer.open(&mut script);
        taken.push(listener.try_accept().unwrap());
        assert_eq!(taken.last().unwrap().local_addr().port(), number);
    }
    assert_eq!(port.try_accept().err(), Some(Error::WouldBlock));
}

#[test]
fn must_42_several_listeners_share_a_port() {
    let mut script = Script::new();
    script.interface.add_address("10.0.0.9/24".parse().unwrap()).unwrap();
    let exact = script.stack.tcp_listen(Local::Addr("10.0.0.9:80".parse().unwrap()), ListenOptions::default()).unwrap();
    let port = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    assert_eq!(script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).err(), Some(Error::AddressInUse));
    assert_eq!(script.stack.tcp_listen(Local::Addr("10.0.0.9:80".parse().unwrap()), ListenOptions::default()).err(), Some(Error::AddressInUse));
    // The listener on the address takes what goes to the address; the other takes the rest.
    let mut peer = Peer::new("10.0.0.2:40000", "10.0.0.9:80");
    peer.open(&mut script);
    let first = exact.try_accept().unwrap();
    assert_eq!(first.local_addr().to_string(), "10.0.0.9:80");
    let mut peer = Peer::v4(80);
    peer.open(&mut script);
    let second = port.try_accept().unwrap();
    assert_eq!(second.local_addr().to_string(), "10.0.0.1:80");
    assert_eq!(exact.try_accept().err(), Some(Error::WouldBlock));
    // Once the listener on the address is gone, the other takes that too.
    drop(exact);
    let mut peer = Peer::new("10.0.0.2:40001", "10.0.0.9:80");
    peer.open(&mut script);
    assert_eq!(port.try_accept().unwrap().local_addr().to_string(), "10.0.0.9:80");
}

#[test]
fn must_43_the_application_may_name_the_local_address() {
    let mut script = Script::new();
    script.interface.add_address("10.0.0.77/24".parse().unwrap()).unwrap();
    let stream = script.stack.tcp_connect(Some("10.0.0.77:0".parse().unwrap()), "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    script.collect();
    let local = stream.local_addr().unwrap();
    assert_eq!(local.ip().to_string(), "10.0.0.77");
    let syn = script.expect();
    assert_eq!(syn.src.to_string(), "10.0.0.77");
    // Address and port.
    let stream = script.stack.tcp_connect(Some("10.0.0.77:1234".parse().unwrap()), "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(stream.local_addr().unwrap().to_string(), "10.0.0.77:1234");
    // The same two ends a second time are taken.
    let again = script.stack.tcp_connect(Some("10.0.0.77:1234".parse().unwrap()), "10.0.0.2:80".parse().unwrap(), TcpOptions::default());
    assert_eq!(again.into_stream().err(), Some(Error::AddressInUse));
    // An address of the other family cannot be.
    let wrong = script.stack.tcp_connect(Some("[fd00::1]:0".parse().unwrap()), "10.0.0.2:80".parse().unwrap(), TcpOptions::default());
    assert_eq!(wrong.into_stream().err(), Some(Error::InvalidInput));
}

#[test]
fn must_44_the_ip_layer_chooses_the_source_address_when_none_is_named() {
    let mut script = Script::new();
    let other = script.stack.add_interface(Interface::ip()).unwrap();
    other.add_address("192.168.5.1/24".parse().unwrap()).unwrap();
    let stream = script.stack.tcp_connect(None, "192.168.5.20:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(stream.local_addr().unwrap().ip().to_string(), "192.168.5.1", "the address of the interface the route leads through");
    let stream = script.stack.tcp_connect(None, "8.8.8.8:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
    assert_eq!(stream.local_addr().unwrap().ip().to_string(), "10.0.0.1");
    script.collect();
    assert_eq!(script.expect().src.to_string(), "10.0.0.1");
    // No route, no connection.
    script.stack.remove_route("::/0".parse().unwrap()).unwrap();
    let unreachable = script.stack.tcp_connect(None, "[2001:db8::1]:80".parse().unwrap(), TcpOptions::default());
    assert_eq!(unreachable.into_stream().err(), Some(Error::NetworkUnreachable));
}

#[test]
fn must_45_every_segment_comes_from_the_address_of_the_connection() {
    // A connection to the second address of the interface answers from that address, to the
    // last segment.
    let mut script = Script::new();
    script.interface.add_address("10.0.0.77/24".parse().unwrap()).unwrap();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::new("10.0.0.2:40000", "10.0.0.77:80");
    peer.open(&mut script);
    let stream = now(now(listener.accept()).unwrap().accept()).unwrap();
    script.write(&stream, b"data");
    peer.expect(&mut script);
    peer.send(&mut script, ACK | PSH, b"data");
    peer.expect(&mut script);
    drop(stream);
    script.collect();
    // Peer::expect checks the source of every segment.
    assert!(peer.expect(&mut script).flags.contains(RST));
}

#[test]
fn must_46_a_connection_to_many_is_refused() {
    let mut script = Script::new();
    for peer in ["224.0.0.1:80", "255.255.255.255:80", "10.0.0.255:80", "[ff02::1]:80", "0.0.0.0:80", "[::]:80", "10.0.0.2:0"] {
        let connect = script.stack.tcp_connect(None, peer.parse().unwrap(), TcpOptions::default());
        assert_eq!(connect.into_stream().err(), Some(Error::InvalidInput), "{peer}");
    }
    script.collect();
    script.expect_nothing();
    assert_eq!(script.stack.connection_count(), 0);
}

#[test]
fn must_57_a_segment_to_many_is_dropped_without_a_word() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Any, ListenOptions::default()).unwrap();
    for (src, dst) in [("10.0.0.2:40000", "10.0.0.255:80"), ("10.0.0.2:40000", "255.255.255.255:80"), ("10.0.0.2:40000", "224.0.0.1:80"), ("[fd00::2]:40000", "[ff02::1]:80")] {
        let mut syn = Tcp::new(src.parse().unwrap(), dst.parse().unwrap());
        syn.flags = SYN;
        script.inject(&syn.build());
        // And a segment that would be answered with a reset if it had gone to one host.
        syn.flags = ACK;
        script.inject(&syn.build());
    }
    script.expect_nothing();
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    assert_eq!(script.stack.stats().dropped(DropReason::NotLocal), 8);
}

#[test]
fn must_63_a_syn_from_an_address_that_cannot_be_is_dropped() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    for src in ["255.255.255.255:40000", "224.0.0.9:40000", "10.0.0.255:40000", "127.0.0.1:40000", "[ff02::1]:40000", "[::1]:40000"] {
        let src: std::net::SocketAddr = src.parse().unwrap();
        let dst = if src.is_ipv4() { "10.0.0.1:80" } else { "[fd00::1]:80" };
        let mut syn = Tcp::new(src, dst.parse().unwrap());
        syn.flags = SYN;
        script.inject(&syn.build());
    }
    script.expect_nothing();
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock));
    assert_eq!((script.stack.connection_count(), script.stack.stats().dropped(DropReason::IpSource)), (0, 6));
}
