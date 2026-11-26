//! Two stacks and a link between them: whatever the link does to the packets, the two ends
//! read the bytes the other end wrote.

use std::time::Duration;

use bytes::Bytes;
use tcpip::tcp::Algorithm;
use tcpip::wire::ethernet::Address;
use tcpip::{AddressStatus, DropReason, Error, Instant, Interface, InterfaceBuilder, ListenOptions, Local, Offload, Route, Stack, TcpListener, TcpOptions, TcpStream};
use tcpip_sim::{Link, World};

/// A stack with one interface that `builder` describes, the address `10.1.0.<host>/24` and a
/// seed of its own.
fn host(host: u8, builder: InterfaceBuilder) -> (Stack, Interface) {
    let stack = Stack::builder().seed([host; 32]).build(Instant::ZERO);
    let interface = stack.add_interface(builder).unwrap();
    interface.add_address(format!("10.1.0.{host}/24").parse().unwrap()).unwrap();
    stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
    (stack, interface)
}

/// Bytes that tell where in a stream they lie.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|index| (index as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed ^ (index >> 11) as u8).collect()
}

/// One end of a transfer: it writes what it has to write, reads until the other end has
/// finished, and then finishes itself.
struct End {
    stream: TcpStream,
    unsent: Bytes,
    received: Vec<u8>,
    finished: bool,
    peer_finished: bool,
}

impl End {
    fn new(stream: TcpStream, data: Vec<u8>) -> End {
        End { stream, unsent: Bytes::from(data), received: Vec::new(), finished: false, peer_finished: false }
    }

    fn pump(&mut self) -> Result<(), Error> {
        while !self.unsent.is_empty() {
            match self.stream.try_send(&mut self.unsent) {
                Ok(_) => {}
                Err(Error::WouldBlock) => break,
                Err(error) => return Err(error),
            }
        }
        if self.unsent.is_empty() && !self.finished {
            self.stream.try_shutdown()?;
            self.finished = true;
        }
        while !self.peer_finished {
            match self.stream.try_recv() {
                Ok(Some(piece)) => self.received.extend_from_slice(&piece),
                Ok(None) => self.peer_finished = true,
                Err(Error::WouldBlock) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.finished && self.peer_finished
    }
}

struct Outcome {
    took: Duration,
    world: World,
    link: usize,
    stacks: (Stack, Stack),
    retransmitted: (u64, u64),
}

/// Sends `up` bytes from a client to a server and `down` bytes back over a link that does
/// `forward` to the client's packets and `back` to the server's, and checks that both ends
/// read what the other wrote.
fn transfer(seed: u64, forward: Link, back: Link, up: usize, down: usize, limit: Duration) -> Outcome {
    transfer_with(seed, forward, back, up, down, limit, TcpOptions::default())
}

/// [`transfer`] between connections with `options`.
fn transfer_with(seed: u64, forward: Link, back: Link, up: usize, down: usize, limit: Duration, options: TcpOptions) -> Outcome {
    transfer_through(&|_| Interface::ip(), seed, forward, back, up, down, limit, options)
}

/// [`transfer_with`] through interfaces that `interface` describes for the two hosts.
#[allow(clippy::too_many_arguments)]
fn transfer_through(interface: &dyn Fn(u8) -> InterfaceBuilder, seed: u64, forward: Link, back: Link, up: usize, down: usize, limit: Duration, options: TcpOptions) -> Outcome {
    let (client_stack, client_interface) = host(1, interface(1));
    let (server_stack, server_interface) = host(2, interface(2));
    let mut world = World::new(seed);
    let link = world.link(client_interface.port(0), server_interface.port(0), forward, back);
    let listening = ListenOptions { connection: options.clone(), ..ListenOptions::default() };
    let listener: TcpListener = server_stack.tcp_listen(Local::Port(80), listening).unwrap();
    let (sent_up, sent_down) = (pattern(1, up), pattern(2, down));
    let stream = client_stack.tcp_connect(None, "10.1.0.2:80".parse().unwrap(), options).into_stream().unwrap();
    let mut client = End::new(stream, sent_up.clone());
    let mut server: Option<End> = None;
    let finished = world.run(Instant::ZERO + limit, |_| {
        if server.is_none()
            && let Ok(incoming) = listener.try_accept()
        {
            let stream = tcpip_sim::poll_once(incoming.accept()).expect("the handshake is done").unwrap();
            server = Some(End::new(stream, sent_down.clone()));
        }
        // A stream cannot be written to before its handshake is done.
        let mut failed = None;
        if client.stream.info().state != tcpip::tcp::State::SynSent {
            failed = client.pump().err();
        }
        if let Some(server) = &mut server {
            failed = failed.or(server.pump().err());
        }
        if let Some(error) = failed {
            panic!(
                "a stream failed: {error}\nclient: {:?}\nserver: {:?}\nthe client dropped {:?}\nthe server dropped {:?}",
                client.stream.info(),
                server.as_ref().map(|server| server.stream.info()),
                client_stack.stats().drops().collect::<Vec<_>>(),
                server_stack.stats().drops().collect::<Vec<_>>(),
            );
        }
        client.done() && server.as_ref().is_some_and(End::done)
    });
    let server = server.expect("the server took the connection");
    assert!(finished, "the transfer did not finish in {limit:?}: the client has read {} of {down} bytes and the server {} of {up}; link {:?}", client.received.len(), server.received.len(), world.stats(link));
    assert!(server.received == sent_up, "the server read what the client wrote");
    assert!(client.received == sent_down, "the client read what the server wrote");
    let retransmitted = (client.stream.info().bytes_retransmitted, server.stream.info().bytes_retransmitted);
    let took = world.now() - Instant::ZERO;
    drop((client, server, listener));
    // What is left: the two ends linger and then are gone, and with them all their memory.
    world.run(world.now() + Duration::from_secs(200), |_| false);
    for stack in [&client_stack, &server_stack] {
        assert_eq!((stack.connection_count(), stack.memory_used()), (0, 0));
    }
    Outcome { took, world, link, stacks: (client_stack, server_stack), retransmitted }
}

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

#[test]
fn a_megabyte_each_way_over_a_clean_link() {
    let link = Link::with_delay(ms(10));
    let outcome = transfer(1, link.clone(), link, 1 << 20, 1 << 20, Duration::from_secs(60));
    assert_eq!(outcome.retransmitted, (0, 0));
    let (forward, back) = outcome.world.stats(outcome.link);
    assert_eq!((forward.lost + forward.dropped, back.lost + back.dropped), (0, 0));
    for stack in [&outcome.stacks.0, &outcome.stacks.1] {
        assert_eq!(stack.stats().dropped_total(), 0, "{:?}", stack.stats().drops().collect::<Vec<_>>());
    }
    assert!(outcome.took < Duration::from_secs(10), "{:?}", outcome.took);
}

#[test]
fn nothing_but_a_request_and_its_response() {
    let link = Link::with_delay(ms(5));
    let outcome = transfer(2, link.clone(), link, 100, 3000, Duration::from_secs(10));
    // The handshake, the request, the response in two round trips of slow start at most, and
    // the close: well under a second on a link of five milliseconds.
    assert!(outcome.took < ms(200), "{:?}", outcome.took);
}

#[test]
fn a_link_that_loses_packets() {
    let link = Link { loss: 20_000, ..Link::with_delay(ms(10)) };
    let outcome = transfer(3, link.clone(), link, 300 << 10, 300 << 10, Duration::from_secs(3600));
    let (forward, back) = outcome.world.stats(outcome.link);
    assert!(forward.lost > 0 && back.lost > 0);
    assert!(outcome.retransmitted.0 > 0 && outcome.retransmitted.1 > 0);
}

#[test]
fn a_link_that_loses_packets_in_bursts() {
    // The link turns bad at one packet in two hundred and stays bad for five packets on
    // average.
    let link = Link { turn_bad: 5_000, turn_good: 200_000, ..Link::with_delay(ms(10)) };
    let outcome = transfer(4, link.clone(), link, 1 << 20, 1 << 20, Duration::from_secs(3600));
    let (forward, _) = outcome.world.stats(outcome.link);
    assert!(forward.lost > 0);
}

#[test]
fn a_link_that_reorders_duplicates_and_corrupts() {
    let link = Link { reorder: 50_000, duplicate: 20_000, corrupt: 10_000, jitter: ms(2), ..Link::with_delay(ms(10)) };
    let outcome = transfer(5, link.clone(), link, 1 << 20, 1 << 20, Duration::from_secs(3600));
    let (forward, back) = outcome.world.stats(outcome.link);
    assert!(forward.reordered > 0 && forward.duplicated > 0 && forward.corrupted > 0 && back.corrupted > 0);
    let corrupted = forward.corrupted + back.corrupted;
    let caught: u64 = [&outcome.stacks.0, &outcome.stacks.1]
        .iter()
        .map(|stack| {
            let stats = stack.stats();
            stats.dropped(DropReason::TransportChecksum) + stats.dropped(DropReason::IpChecksum) + stats.dropped(DropReason::IpHeader) + stats.dropped(DropReason::NotLocal) + stats.dropped(DropReason::TransportHeader) + stats.dropped(DropReason::NoConnection)
        })
        .sum();
    assert!(caught > 0 && caught <= corrupted + 5, "{caught} of {corrupted} corrupted packets were caught by a check");
}

#[test]
fn a_narrow_link_with_a_short_queue() {
    // A megabit a second and a queue of thirty packets.
    let link = Link { rate: Some(125_000), queue: 45_000, ..Link::with_delay(ms(20)) };
    // Buffers large enough that the congestion window is what holds the sender back.
    let options = TcpOptions { send_buffer: (1 << 20, 4 << 20), receive_buffer: (1 << 20, 6 << 20), ..TcpOptions::default() };
    let outcome = transfer_with(6, link.clone(), link, 500 << 10, 20 << 10, Duration::from_secs(3600), options);
    let (forward, _) = outcome.world.stats(outcome.link);
    assert!(forward.dropped > 0, "the sender filled the queue: {forward:?}");
    // Half a megabyte at a megabit a second takes four seconds at the least.
    assert!(outcome.took > Duration::from_secs(4), "{:?}", outcome.took);
}

/// The three congestion controls, with buffers large enough that the congestion window is
/// what holds a sender back.
fn algorithms() -> [(&'static str, TcpOptions); 3] {
    let options = |congestion: Algorithm| TcpOptions { congestion, send_buffer: (1 << 20, 4 << 20), receive_buffer: (1 << 20, 6 << 20), ..TcpOptions::default() };
    [("reno", options(Algorithm::Reno)), ("cubic", options(Algorithm::Cubic)), ("bbr", options(Algorithm::Bbr))]
}

#[test]
fn losses_are_repaired_without_waiting_for_the_timer() {
    // One packet in a hundred is lost on a path of 40 ms. A megabyte is some 700 packets:
    // seven losses or so each way. A sender that waited for its retransmission timer at
    // every loss would stand still for a quarter of a second each time and start again
    // from one packet.
    for (name, options) in algorithms() {
        let link = Link { loss: 10_000, ..Link::with_delay(ms(20)) };
        let outcome = transfer_with(11, link.clone(), link, 1 << 20, 1 << 10, Duration::from_secs(3600), options);
        let (forward, _) = outcome.world.stats(outcome.link);
        assert!(forward.lost >= 3, "{name}: {forward:?}");
        assert!(outcome.took < Duration::from_secs(8), "{name} took {:?}", outcome.took);
        // What goes again is what was lost, and little else.
        assert!(outcome.retransmitted.0 <= (forward.lost + 4) * 1460, "{name} sent {} bytes again for {} lost packets", outcome.retransmitted.0, forward.lost);
    }
}

#[test]
fn packets_that_overtake_each_other_are_not_taken_for_lost() {
    // One packet in twenty is held back for three milliseconds on a path of 40 ms, and
    // those behind it overtake it. Nothing is lost.
    for (name, options) in algorithms() {
        let link = Link { reorder: 50_000, reorder_delay: ms(3), ..Link::with_delay(ms(20)) };
        let outcome = transfer_with(12, link.clone(), Link::with_delay(ms(20)), 2 << 20, 1 << 10, Duration::from_secs(3600), options);
        let (forward, _) = outcome.world.stats(outcome.link);
        assert!(forward.reordered > 20 && forward.lost + forward.dropped == 0, "{name}: {forward:?}");
        // A few of the first packets that are overtaken go again, before the connection has
        // seen that its path does this; after that it waits for them.
        assert!(outcome.retransmitted.0 <= 20 * 1460, "{name} sent {} bytes again", outcome.retransmitted.0);
        assert!(outcome.took < Duration::from_secs(8), "{name} took {:?}", outcome.took);
    }
}

#[test]
fn a_narrow_link_is_filled() {
    // Eight megabits a second, 40 ms there and back, a queue of one round trip's worth.
    // Four megabytes take four seconds at the rate of the link.
    for (name, options) in algorithms() {
        let link = Link { rate: Some(1_000_000), queue: 40_000, ..Link::with_delay(ms(20)) };
        let outcome = transfer_with(13, link, Link::with_delay(ms(20)), 4 << 20, 1 << 10, Duration::from_secs(3600), options);
        assert!(outcome.took > Duration::from_secs(4), "{name} took {:?}", outcome.took);
        assert!(outcome.took < Duration::from_secs(7), "{name} took {:?}: less than three fifths of what the link carries", outcome.took);
    }
}

#[test]
fn a_link_that_loses_at_random_does_not_starve_a_sender_that_measures_its_rate() {
    // One packet in fifty is lost by chance on a link of eight megabits a second. A sender
    // that halves its window at every loss gets a fraction of the link; one that goes by
    // the rate at which its data arrives fills it.
    let link = Link { loss: 20_000, rate: Some(1_000_000), queue: 40_000, ..Link::with_delay(ms(20)) };
    let took = |index: usize| {
        let (_, options) = algorithms().into_iter().nth(index).unwrap();
        transfer_with(14, link.clone(), Link::with_delay(ms(20)), 4 << 20, 1 << 10, Duration::from_secs(3600), options).took
    };
    let (reno, bbr) = (took(0), took(2));
    assert!(bbr < Duration::from_secs(8), "bbr took {bbr:?}");
    assert!(bbr * 2 < reno, "bbr took {bbr:?}, reno {reno:?}");
}

#[test]
fn devices_that_cut_segments_carry_the_same_data() {
    // The stacks hand their devices segments of up to 64 KiB, which the devices cut into
    // packets; the packets of a batch are joined again where they arrive. The link loses
    // and reorders packets, not segments.
    let offload = Offload { tcp_segments: true, udp_segments: true, checksum: true };
    for (name, options) in algorithms() {
        let clean = Link::with_delay(ms(5));
        let through = |_: u8| Interface::ip().offload(offload);
        let outcome = transfer_through(&through, 21, clean.clone(), clean, 4 << 20, 4 << 20, Duration::from_secs(600), options.clone());
        assert_eq!(outcome.retransmitted, (0, 0), "{name}");
        // Far fewer segments than packets, in both directions.
        for stack in [&outcome.stacks.0, &outcome.stacks.1] {
            let counts = stack.stats().tcp();
            assert!(counts.segments_received * 4 < counts.packets_received, "{name}: {counts:?}");
            assert!(counts.segments_sent * 4 < stack.stats().traffic().tx_bytes / 1500, "{name}: {counts:?}");
        }
        let rough = Link { loss: 10_000, reorder: 20_000, ..Link::with_delay(ms(5)) };
        let outcome = transfer_through(&through, 22, rough.clone(), rough, 1 << 20, 1 << 20, Duration::from_secs(3600), options);
        assert!(outcome.retransmitted.0 > 0 && outcome.retransmitted.1 > 0, "{name}");
    }
}

#[test]
fn whatever_a_link_does_every_algorithm_gets_the_data_through() {
    // Links drawn at random: delay, rate, queue, loss, bursts, reordering, duplicates.
    let mut choose = tcpip::random::Numbers::new([0x77; 32]);
    for round in 0..24u64 {
        let mut pick = |below: u64| choose.below(below);
        let link = Link {
            delay: ms(1 + pick(80)),
            jitter: ms(pick(4)),
            rate: (pick(3) > 0).then(|| 50_000 + pick(2_000_000)),
            queue: 8_000 + pick(200_000) as usize,
            loss: pick(40_000) as u32,
            turn_bad: pick(3_000) as u32,
            turn_good: 100_000 + pick(400_000) as u32,
            reorder: pick(60_000) as u32,
            reorder_delay: ms(1 + pick(30)),
            duplicate: pick(20_000) as u32,
            ..Link::default()
        };
        let (name, options) = algorithms().into_iter().nth(round as usize % 3).unwrap();
        let outcome = transfer_with(100 + round, link.clone(), link.clone(), 200 << 10, 100 << 10, Duration::from_secs(7200), options);
        assert!(outcome.took < Duration::from_secs(3600), "{name} over {link:?} took {:?}", outcome.took);
    }
}

#[test]
fn the_same_seed_gives_the_same_run() {
    let link = Link { loss: 30_000, reorder: 30_000, jitter: ms(3), ..Link::with_delay(ms(10)) };
    let run = |seed: u64| {
        let outcome = transfer(seed, link.clone(), link.clone(), 100 << 10, 100 << 10, Duration::from_secs(3600));
        (outcome.took, outcome.world.stats(outcome.link), outcome.retransmitted)
    };
    assert_eq!(run(7), run(7));
    assert_ne!(run(7), run(8));
}

/// The interface of a host on an Ethernet that uses its addresses from the start.
fn on_ethernet(host: u8) -> InterfaceBuilder {
    Interface::ethernet(Address([2, 0, 0, 0, 0, host])).conflict_detection(false)
}

#[test]
fn two_hosts_on_an_ethernet_find_each_other() {
    // A link that loses frames: the questions for hardware addresses get lost like
    // everything else, and are asked again.
    let link = Link { loss: 20_000, mtu: 1514, ..Link::with_delay(ms(5)) };
    let outcome = transfer_through(&on_ethernet, 31, link.clone(), link, 2 << 20, 1 << 20, Duration::from_secs(600), TcpOptions::default());
    for stack in [&outcome.stacks.0, &outcome.stacks.1] {
        // Connections that make progress show that the neighbor is there: whatever waited
        // for a neighbor waited at the start, and nothing was given up.
        assert_eq!(stack.stats().dropped(DropReason::Neighbor), 0);
        assert_eq!(stack.stats().dropped(DropReason::LinkAddress) + stack.stats().dropped(DropReason::LinkHeader), 0);
    }
}

#[test]
fn hosts_that_are_given_one_address_do_not_both_use_it() {
    let own = |host: u8| Interface::ethernet(Address([2, 0, 0, 0, 0, host]));
    let build = |seed: u8, host: u8| {
        let stack = Stack::builder().seed([seed; 32]).build(Instant::ZERO);
        let interface = stack.add_interface(own(host)).unwrap();
        (stack, interface)
    };
    // Two hosts with addresses of their own: both come to use theirs.
    let ((_first_stack, first), (_second_stack, second)) = (build(1, 1), build(2, 2));
    first.add_address("10.2.0.1/24".parse().unwrap()).unwrap();
    second.add_address("10.2.0.2/24".parse().unwrap()).unwrap();
    let mut world = World::new(5);
    let link = Link { mtu: 1514, ..Link::with_delay(ms(1)) };
    world.link(first.port(0), second.port(0), link.clone(), link.clone());
    world.run(Instant::from_secs(15), |_| false);
    assert_eq!(first.address_status("10.2.0.1".parse().unwrap()), Some(AddressStatus::Assigned));
    assert_eq!(second.address_status("10.2.0.2".parse().unwrap()), Some(AddressStatus::Assigned));
    assert_eq!((first.addresses().len(), second.addresses().len()), (2, 2), "each with its address on the link as well");
    // A third host is given the address of the first, which answers its question.
    let (_third_stack, third) = build(3, 3);
    let mut world = World::new(6);
    world.link(first.port(0), third.port(0), link.clone(), link.clone());
    third.add_address("10.2.0.1/24".parse().unwrap()).unwrap();
    world.run(Instant::from_secs(30), |_| false);
    assert_eq!(third.address_status("10.2.0.1".parse().unwrap()), Some(AddressStatus::Duplicate));
    assert_eq!(first.address_status("10.2.0.1".parse().unwrap()), Some(AddressStatus::Assigned));
    // Two hosts that start out with the same IPv6 address within the same second: the one
    // that hears the other ask before it has asked itself gives the address up, and the
    // other one has it.
    let ((_a_stack, a), (_b_stack, b)) = (build(4, 4), build(5, 5));
    a.add_address("fd00::7/64".parse().unwrap()).unwrap();
    b.add_address("fd00::7/64".parse().unwrap()).unwrap();
    let mut world = World::new(7);
    world.link(a.port(0), b.port(0), link.clone(), link);
    world.run(Instant::from_secs(10), |_| false);
    let statuses = [a.address_status("fd00::7".parse().unwrap()).unwrap(), b.address_status("fd00::7".parse().unwrap()).unwrap()];
    assert!(statuses.contains(&AddressStatus::Duplicate) && !statuses.contains(&AddressStatus::Tentative), "{statuses:?}");
    assert!(statuses.iter().filter(|status| **status == AddressStatus::Assigned).count() <= 1);
}
