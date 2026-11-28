//! The stack under threads that shuttle runs in schedules of its choosing: devices, timers
//! and applications at work on the same connections and sockets at once. No schedule may
//! bring a deadlock or a panic, data arrives whole and in order, and when everything is
//! closed nothing is left.
//!
//! Built only with `--cfg tcpip_shuttle`, which gives the stack shuttle's locks and atomics:
//!
//! ```text
//! RUSTFLAGS="--cfg tcpip_shuttle" cargo test --release -p tcpip-sim --test shuttle --target-dir target/shuttle
//! ```

#![cfg(tcpip_shuttle)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use shuttle::rand::{Rng, thread_rng};
use shuttle::scheduler::{PctScheduler, RandomScheduler};
use shuttle::thread;
use tcpip::capture::Direction;
use tcpip::ip::hook::Packet;
use tcpip::{Datagram, DropReason, Error, Hook, Instant, Interface, ListenOptions, Local, Port, Received, Route, Stack, TcpOptions, TcpStream, UdpOptions, Verdict};
use tcpip_sim::now;
use tcpip_sim::packet::Sent;

/// Runs `test` in schedules that are drawn at random, and in as many that change which
/// thread goes first at a few points drawn at random: 2,000 of each, or as many as the
/// environment variable `TCPIP_SHUTTLE_ITERATIONS` says.
fn check(test: impl Fn() + Send + Sync + Clone + 'static) {
    let iterations = match std::env::var("TCPIP_SHUTTLE_ITERATIONS") {
        Ok(iterations) => iterations.parse().expect("a number of schedules"),
        Err(_) => 2000,
    };
    let config = || {
        let mut config = shuttle::Config::new();
        config.stack_size = 2 << 20;
        config.max_steps = shuttle::MaxSteps::FailAfter(50_000_000);
        config
    };
    shuttle::Runner::new(RandomScheduler::new(iterations), config()).run(test.clone());
    shuttle::Runner::new(PctScheduler::new(3, iterations), config()).run(test);
}

/// The byte at `index` of the data that is sent.
fn pattern(index: usize) -> u8 {
    (index % 251) as u8
}

/// Time that every thread reads and the timer thread moves on.
#[derive(Clone)]
struct Time(Arc<AtomicU64>);

impl Time {
    fn now(&self) -> Instant {
        Instant::from_micros(self.0.load(Ordering::Relaxed))
    }

    fn pass(&self, by: Duration) -> Instant {
        Instant::from_micros(self.0.fetch_add(by.as_micros() as u64, Ordering::Relaxed) + by.as_micros() as u64)
    }

    /// One step of a thread that runs the timers of `stacks` for as long as the threads of
    /// a test are at work. No test takes ten minutes of this time: one that does has come
    /// to a halt, and its connections are shown.
    fn tick(&self, stacks: &[Stack]) {
        let now = self.pass(Duration::from_micros(500));
        if now > Instant::from_secs(600) {
            let connections: Vec<_> = stacks.iter().map(|stack| (stack.connections(), stack.memory_used(), stack.next_timer())).collect();
            panic!("nothing has ended by {now:?}: {connections:#?}");
        }
        for stack in stacks {
            if stack.next_timer().is_some_and(|timer| timer <= now) {
                stack.advance(now);
            }
        }
    }
}

/// Two stacks on one link: `10.0.0.1` and `10.0.0.2`.
struct Pair {
    stacks: [Stack; 2],
    interfaces: [Interface; 2],
    ports: [Port; 2],
    time: Time,
    done: Arc<AtomicBool>,
    /// How many of the device threads are carrying packets from one port to the other.
    carrying: Arc<AtomicUsize>,
}

fn stack(seed: u8, address: &str) -> (Stack, Interface, Port) {
    let stack = Stack::builder([seed; 32]).shards(4).build(Instant::ZERO);
    let interface = stack.add_interface(Interface::ip()).unwrap();
    interface.add_address(format!("{address}/24").parse().unwrap()).unwrap();
    stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
    let port = interface.port(0);
    (stack, interface, port)
}

/// Takes what waits at one port to the other. Returns how many packets that were.
fn ferry(from: &Port, to: &Port, now: Instant) -> usize {
    if from.waiting() == 0 {
        return 0;
    }
    let mut frames = Vec::new();
    from.output(now, &mut |packets| frames.extend(packets.iter().map(|packet| Sent::of(packet).bytes)));
    to.input(now, frames.iter().map(|frame| Received::borrowed(frame)));
    frames.len()
}

impl Pair {
    fn new() -> Pair {
        let (first, first_interface, first_port) = stack(1, "10.0.0.1");
        let (second, second_interface, second_port) = stack(2, "10.0.0.2");
        Pair {
            stacks: [first, second],
            interfaces: [first_interface, second_interface],
            ports: [first_port, second_port],
            time: Time(Arc::default()),
            done: Arc::default(),
            carrying: Arc::default(),
        }
    }

    /// A question for a thread to ask: whether no packet is on its way, none waiting at a
    /// port and none being carried. The ports are looked at first: a packet is counted as
    /// carried before it leaves one.
    fn quiet_check(&self) -> impl Fn() -> bool + Send + 'static {
        let (ports, carrying) = (self.ports.clone(), self.carrying.clone());
        move || ports.iter().all(|port| port.waiting() == 0) && carrying.load(Ordering::Relaxed) == 0
    }

    /// The threads of the two devices, one for each direction, and the thread of the timers.
    fn run(&self) -> Vec<thread::JoinHandle<()>> {
        let mut threads = Vec::new();
        for direction in 0..2 {
            let (from, to) = (self.ports[direction].clone(), self.ports[1 - direction].clone());
            let (time, done, carrying) = (self.time.clone(), self.done.clone(), self.carrying.clone());
            threads.push(thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    carrying.fetch_add(1, Ordering::Relaxed);
                    ferry(&from, &to, time.now());
                    carrying.fetch_sub(1, Ordering::Relaxed);
                    thread::yield_now();
                }
            }));
        }
        let (stacks, time, done) = (self.stacks.clone(), self.time.clone(), self.done.clone());
        threads.push(thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                time.tick(&stacks);
                thread::yield_now();
            }
        }));
        threads
    }

    /// Ends the threads that go on until they are told, and waits for all of them.
    fn finish(&self, threads: Vec<thread::JoinHandle<()>>) {
        self.done.store(true, Ordering::Relaxed);
        for thread in threads {
            thread.join().unwrap();
        }
    }

    /// With every thread gone and every socket closed: the two stacks talk until neither has
    /// anything to say, time passes, and nothing is left in either.
    fn settle(&self) {
        for _ in 0..400 {
            let now = self.time.pass(Duration::from_secs(1));
            for stack in &self.stacks {
                stack.advance(now);
            }
            while ferry(&self.ports[0], &self.ports[1], now) + ferry(&self.ports[1], &self.ports[0], now) > 0 {}
        }
        for stack in &self.stacks {
            assert_eq!((stack.connection_count(), stack.memory_used(), stack.next_timer()), (0, 0, None));
        }
    }
}

/// Writes `total` bytes of the pattern to a stream and closes it. Stops when the stream
/// fails, and says whether it did.
fn write(stream: &TcpStream, total: usize) -> Result<(), Error> {
    let data: Bytes = (0..total).map(pattern).collect::<Vec<u8>>().into();
    let mut sent = 0;
    while sent < total {
        let mut piece = data.slice(sent..total.min(sent + 1 + thread_rng().gen_range(0..3000)));
        match stream.try_send(&mut piece) {
            Ok(taken) => sent += taken,
            Err(Error::WouldBlock) => {}
            Err(error) => return Err(error),
        }
        thread::yield_now();
    }
    loop {
        match stream.try_shutdown() {
            Ok(()) => return Ok(()),
            Err(Error::WouldBlock) => thread::yield_now(),
            Err(error) => return Err(error),
        }
    }
}

/// Reads a stream to its end and checks every byte against the pattern. Returns how many
/// bytes came, and the failure that ended the stream if one did.
fn read(stream: &TcpStream) -> (usize, Option<Error>) {
    let mut read = 0;
    loop {
        match stream.try_recv() {
            Ok(Some(piece)) => {
                for byte in &piece[..] {
                    assert_eq!(*byte, pattern(read), "byte {read} of the stream");
                    read += 1;
                }
            }
            Ok(None) => return (read, None),
            Err(Error::WouldBlock) => {}
            Err(error) => return (read, Some(error)),
        }
        thread::yield_now();
    }
}

/// Waits for a connection at a listener.
fn accept(listener: &tcpip::TcpListener) -> TcpStream {
    loop {
        match listener.try_accept() {
            Ok(incoming) => return now(incoming.accept()).unwrap(),
            Err(Error::WouldBlock) => thread::yield_now(),
            Err(error) => panic!("the listener failed: {error}"),
        }
    }
}

#[test]
fn a_transfer_between_two_stacks_survives_any_schedule() {
    check(
        || {
            const TOTAL: usize = 24_000;
            let pair = Pair::new();
            let listener = pair.stacks[1].tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
            let threads = pair.run();
            let client = pair.stacks[0].tcp_connect(None, "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
            let writer = thread::spawn(move || {
                write(&client, TOTAL).unwrap();
                client
            });
            let reader = thread::spawn(move || {
                let server = accept(&listener);
                let outcome = read(&server);
                // The other direction is closed too, and the peer sees it.
                while server.try_shutdown() == Err(Error::WouldBlock) {
                    thread::yield_now();
                }
                (server, outcome)
            });
            let client = writer.join().unwrap();
            let (server, outcome) = reader.join().unwrap();
            assert_eq!(outcome, (TOTAL, None));
            assert_eq!(read(&client), (0, None));
            pair.finish(threads);
            drop((client, server));
            pair.settle();
        },
    );
}

#[test]
fn a_connection_is_aborted_while_everything_else_goes_on() {
    check(
        || {
            const TOTAL: usize = 24_000;
            let pair = Pair::new();
            let listener = pair.stacks[1].tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
            let threads = pair.run();
            let client = Arc::new(pair.stacks[0].tcp_connect(None, "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap());
            let writer = {
                let client = client.clone();
                thread::spawn(move || write(&client, TOTAL))
            };
            // The reader waits for the connection. One that was aborted before its handshake
            // was done never comes: the reader knows once the client is aborted, no packet
            // is on its way and the stack of the listener has no connection.
            let aborted = Arc::new(AtomicBool::new(false));
            let reader = {
                let (aborted, quiet, stack) = (aborted.clone(), pair.quiet_check(), pair.stacks[1].clone());
                thread::spawn(move || {
                    loop {
                        let gone = aborted.load(Ordering::Relaxed);
                        match listener.try_accept() {
                            // One that was reset while it waited to be accepted says so.
                            Ok(incoming) => match now(incoming.accept()) {
                                Ok(server) => return read(&server),
                                Err(error) => return (0, Some(error)),
                            },
                            Err(Error::WouldBlock) if gone && quiet() && stack.connection_count() == 0 => return (0, Some(Error::ConnectionReset)),
                            Err(Error::WouldBlock) => thread::yield_now(),
                            Err(error) => panic!("the listener failed: {error}"),
                        }
                    }
                })
            };
            // Someone looks at every connection all the while.
            let watcher = {
                let (stacks, done) = (pair.stacks.clone(), pair.done.clone());
                thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        for stack in &stacks {
                            for connection in stack.connections() {
                                assert!(connection.info.bytes_acked <= TOTAL as u64 + 2);
                            }
                        }
                        thread::yield_now();
                    }
                })
            };
            // The client is aborted at a moment of the schedule's choosing.
            let aborter = {
                let (client, aborted) = (client.clone(), aborted.clone());
                let wait = thread_rng().gen_range(0..400);
                thread::spawn(move || {
                    for _ in 0..wait {
                        thread::yield_now();
                    }
                    client.abort();
                    aborted.store(true, Ordering::Relaxed);
                })
            };
            aborter.join().unwrap();
            let written = writer.join().unwrap();
            let (read, failure) = reader.join().unwrap();
            // Either everything was through before the abort, or the reader was told.
            match failure {
                None => assert_eq!((read, written), (TOTAL, Ok(()))),
                Some(error) => assert_eq!(error, Error::ConnectionReset),
            }
            pair.finish(threads);
            watcher.join().unwrap();
            drop(client);
            pair.settle();
        },
    );
}

#[test]
fn an_interface_is_removed_while_a_connection_sends_through_it() {
    check(
        || {
            const TOTAL: usize = 24_000;
            let pair = Pair::new();
            // The client reaches the server through a second interface of its own, whose
            // device carries what it gets to the server, until it is removed at a moment of
            // the schedule's choosing. From then on the first interface carries everything.
            let other = pair.stacks[0].add_interface(Interface::ip()).unwrap();
            pair.stacks[0].add_route("10.0.0.2/32".parse().unwrap(), Route::through(&other)).unwrap();
            let listener = pair.stacks[1].tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
            let mut threads = pair.run();
            // Once the removal is done, nothing comes to the port: what was sent through the
            // interface from a configuration that still had it is dropped.
            let removed = Arc::new(AtomicBool::new(false));
            threads.push({
                let (from, to, time, done, removed) = (other.port(0), pair.ports[1].clone(), pair.time.clone(), pair.done.clone(), removed.clone());
                thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        let after = removed.load(Ordering::SeqCst);
                        let carried = ferry(&from, &to, time.now());
                        assert!(!after || carried == 0, "{carried} packets came to a removed port");
                        thread::yield_now();
                    }
                })
            });
            let client = pair.stacks[0].tcp_connect(None, "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
            let writer = thread::spawn(move || {
                write(&client, TOTAL).unwrap();
                client
            });
            let reader = thread::spawn(move || {
                let server = accept(&listener);
                let outcome = read(&server);
                while server.try_shutdown() == Err(Error::WouldBlock) {
                    thread::yield_now();
                }
                (server, outcome)
            });
            let remover = {
                let wait = thread_rng().gen_range(0..400);
                thread::spawn(move || {
                    for _ in 0..wait {
                        thread::yield_now();
                    }
                    other.remove().unwrap();
                    removed.store(true, Ordering::SeqCst);
                })
            };
            remover.join().unwrap();
            let client = writer.join().unwrap();
            let (server, outcome) = reader.join().unwrap();
            assert_eq!(outcome, (TOTAL, None));
            assert_eq!(read(&client), (0, None));
            pair.finish(threads);
            drop((client, server));
            pair.settle();
        },
    );
}

/// Datagrams are sent through a second interface, which `builder` describes, while it is
/// removed. Each of them left before the removal, went through the first interface after it,
/// or was dropped with the second one: none waits at the port of the second interface or for
/// a neighbor of it, and nothing stays counted. Returns how many datagrams the first
/// interface carried and how many packets were dropped with the second.
fn send_while_removed(builder: tcpip::InterfaceBuilder) -> (u64, u64) {
    let (stack, _interface, port) = stack(1, "10.0.0.1");
    let other = stack.add_interface(builder).unwrap();
    stack.add_route("10.0.0.2/32".parse().unwrap(), Route::through(&other)).unwrap();
    let removed_port = other.port(0);
    let socket = stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let sender = thread::spawn(move || {
        for index in 0..6u8 {
            socket.try_send(&[Datagram::to("10.0.0.2:4000".parse().unwrap(), Bytes::from(vec![index]))]).unwrap();
            thread::yield_now();
        }
    });
    let remover = thread::spawn(move || other.remove().unwrap());
    sender.join().unwrap();
    remover.join().unwrap();
    assert_eq!(removed_port.waiting(), 0);
    let mut carried = 0;
    port.output(Instant::ZERO, &mut |packets| carried += packets.len() as u64);
    assert_eq!(stack.memory_used(), 0);
    (carried, stack.stats().dropped(DropReason::InterfaceRemoved))
}

#[test]
fn what_is_sent_through_an_interface_as_it_is_removed_is_carried_or_dropped() {
    check(|| {
        let (carried, dropped) = send_while_removed(Interface::ip());
        assert_eq!(carried + dropped, 6);
    });
}

#[test]
fn what_waits_for_a_neighbor_of_an_interface_as_it_is_removed_is_dropped() {
    check(|| {
        // The neighbor never answers: what goes that way waits for it, behind a question
        // in the port, until the interface is removed.
        let (carried, dropped) = send_while_removed(Interface::ethernet(tcpip::wire::ethernet::Address([2, 0, 0, 0, 0, 1])).conflict_detection(false));
        assert!(carried + dropped >= 6, "{carried} carried, {dropped} dropped");
    });
}

#[test]
fn both_ends_of_a_connection_live_in_one_stack() {
    check(
        || {
            const TOTAL: usize = 16_000;
            let (stack, _interface, _port) = stack(3, "10.0.0.1");
            let time = Time(Arc::default());
            let done = Arc::new(AtomicBool::new(false));
            let listener = stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
            let timers = {
                let (stack, time, done) = (stack.clone(), time.clone(), done.clone());
                thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        time.tick(std::slice::from_ref(&stack));
                        thread::yield_now();
                    }
                })
            };
            // Each end writes and reads at once: four threads on two connections' worth of
            // state, which may share a lock or have one each.
            let client = Arc::new(stack.tcp_connect(None, "10.0.0.1:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap());
            let server = Arc::new(accept(&listener));
            let mut threads = Vec::new();
            for stream in [&client, &server] {
                let (writing, reading) = (stream.clone(), stream.clone());
                threads.push(thread::spawn(move || {
                    write(&writing, TOTAL).unwrap();
                    (0, None)
                }));
                threads.push(thread::spawn(move || read(&reading)));
            }
            let outcomes: Vec<(usize, Option<Error>)> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
            assert_eq!(outcomes, [(0, None), (TOTAL, None), (0, None), (TOTAL, None)]);
            done.store(true, Ordering::Relaxed);
            timers.join().unwrap();
            drop((client, server, listener));
            for _ in 0..400 {
                stack.advance(time.pass(Duration::from_secs(1)));
            }
            assert_eq!((stack.connection_count(), stack.memory_used(), stack.next_timer()), (0, 0, None));
        },
    );
}

/// A hook that counts the packets it sees arrive.
struct Counting(AtomicUsize);

impl Hook for Counting {
    fn prerouting(&self, _packet: &mut Packet<'_>) -> Verdict {
        self.0.fetch_add(1, Ordering::Relaxed);
        Verdict::Accept
    }
}

#[test]
fn datagrams_arrive_while_the_configuration_changes_and_captures_come_and_go() {
    check(
        || {
            const COUNT: usize = 24;
            let pair = Pair::new();
            let peer: SocketAddr = "10.0.0.2:53".parse().unwrap();
            let sender = pair.stacks[0].udp_bind(Local::Port(4000), UdpOptions::default()).unwrap();
            let receiver = pair.stacks[1].udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
            let threads = pair.run();
            let sending = thread::spawn(move || {
                let mut sent = 0;
                while sent < COUNT {
                    let payload = Bytes::from(vec![sent as u8; 100 + sent]);
                    match sender.try_send(&[Datagram::to(peer, payload)]) {
                        Ok(taken) => sent += taken,
                        Err(Error::WouldBlock) => {}
                        Err(error) => panic!("sending failed: {error}"),
                    }
                    thread::yield_now();
                }
            });
            // The receiving stack gets and loses an address, a route and its hooks.
            let hook = Arc::new(Counting(AtomicUsize::new(0)));
            let changing = {
                let (stack, interface, done, hook) = (pair.stacks[1].clone(), pair.interfaces[1].clone(), pair.done.clone(), hook.clone());
                thread::spawn(move || {
                    let mut round = 0;
                    while !done.load(Ordering::Relaxed) {
                        match round % 6 {
                            0 => interface.add_address("10.0.9.1/24".parse().unwrap()).unwrap(),
                            1 => stack.add_route("192.0.2.0/24".parse().unwrap(), Route::through(&interface)).unwrap(),
                            2 => stack.set_hooks(vec![hook.clone()]),
                            3 => interface.remove_address("10.0.9.1".parse().unwrap()).unwrap(),
                            4 => stack.remove_route("192.0.2.0/24".parse().unwrap()).unwrap(),
                            _ => stack.set_hooks(Vec::new()),
                        }
                        round += 1;
                        thread::yield_now();
                    }
                })
            };
            // Captures of its interface begin and end; each sees whole datagrams that arrive.
            let capturing = {
                let (stack, interface, done) = (pair.stacks[1].clone(), pair.interfaces[1].clone(), pair.done.clone());
                thread::spawn(move || {
                    let mut seen = 0;
                    while !done.load(Ordering::Relaxed) {
                        let capture = stack.capture(&interface).unwrap();
                        for _ in 0..thread_rng().gen_range(1..40) {
                            thread::yield_now();
                        }
                        while let Some(captured) = capture.try_recv() {
                            assert_eq!(captured.direction, Direction::In);
                            let index = usize::from(captured.frame[28]);
                            assert_eq!(captured.frame.len(), 28 + 100 + index);
                            seen += 1;
                        }
                        assert_eq!(capture.missed(), 0);
                    }
                    seen
                })
            };
            // Every datagram arrives once, in the order it was sent: the link keeps the order.
            let mut next = 0;
            while next < COUNT {
                match receiver.try_recv() {
                    Ok(datagram) => {
                        assert_eq!((datagram.payload.len(), datagram.payload[0]), (100 + next, next as u8));
                        next += 1;
                    }
                    Err(Error::WouldBlock) => thread::yield_now(),
                    Err(error) => panic!("receiving failed: {error}"),
                }
            }
            sending.join().unwrap();
            pair.finish(threads);
            changing.join().unwrap();
            assert!(capturing.join().unwrap() <= COUNT);
            assert!(hook.0.load(Ordering::Relaxed) <= COUNT);
            assert_eq!(receiver.try_recv().err(), Some(Error::WouldBlock));
            drop(receiver);
            pair.settle();
        },
    );
}

/// Watches the segments that several threads carry from a port at once: on a link that
/// loses nothing, every segment of a connection starts where the ones before it have ended,
/// or before that when it is sent again.
#[derive(Default)]
struct Order {
    /// For each pair of ports, where the segments so far have ended.
    ends: shuttle::sync::Mutex<HashMap<(u16, u16), u32>>,
    /// How many segments started beyond that.
    gaps: AtomicUsize,
}

impl Order {
    /// Sees an IPv4 packet on its way.
    fn see(&self, packet: &[u8]) {
        if packet[9] != 6 {
            return;
        }
        let tcp = &packet[usize::from(packet[0] & 0x0f) * 4..];
        let ports = (u16::from_be_bytes([tcp[0], tcp[1]]), u16::from_be_bytes([tcp[2], tcp[3]]));
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        // The sequence space a segment takes: its data, and one for each of SYN and FIN.
        let len = tcp.len() - usize::from(tcp[12] >> 4) * 4 + usize::from(tcp[13] & 0x02 != 0) + usize::from(tcp[13] & 0x01 != 0);
        if len == 0 {
            return;
        }
        let end = seq.wrapping_add(len as u32);
        let mut ends = self.ends.lock().unwrap();
        match ends.get_mut(&ports) {
            None => {
                ends.insert(ports, end);
            }
            Some(so_far) => {
                if (seq.wrapping_sub(*so_far) as i32) > 0 {
                    self.gaps.fetch_add(1, Ordering::Relaxed);
                }
                if (end.wrapping_sub(*so_far) as i32) > 0 {
                    *so_far = end;
                }
            }
        }
    }
}

/// Takes one batch of what waits at one port to the other, as one of several threads that do
/// so at once: the batch is held until the other port has its packets.
fn carry(from: &Port, to: &Port, now: Instant, order: &Order) {
    let Some(batch) = from.take(now) else { return };
    let frames: Vec<Vec<u8>> = batch.packets().iter().map(|packet| Sent::of(packet).bytes).collect();
    for frame in &frames {
        order.see(frame);
    }
    to.input(now, frames.iter().map(|frame| Received::borrowed(frame)));
}

#[test]
fn several_threads_carry_the_packets_of_a_port_at_once() {
    check(
        || {
            const TOTAL: usize = 8_000;
            const STREAMS: usize = 3;
            let pair = Pair::new();
            let order = Arc::new(Order::default());
            let listener = pair.stacks[1].tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
            // Two threads for each direction of the link, and the thread of the timers.
            let mut threads = Vec::new();
            for carrier in 0..4 {
                let (from, to) = (pair.ports[carrier % 2].clone(), pair.ports[1 - carrier % 2].clone());
                let (time, done, carrying, order) = (pair.time.clone(), pair.done.clone(), pair.carrying.clone(), order.clone());
                threads.push(thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        carrying.fetch_add(1, Ordering::Relaxed);
                        carry(&from, &to, time.now(), &order);
                        carrying.fetch_sub(1, Ordering::Relaxed);
                        thread::yield_now();
                    }
                }));
            }
            let (stacks, time, done) = (pair.stacks.clone(), pair.time.clone(), pair.done.clone());
            threads.push(thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    time.tick(&stacks);
                    thread::yield_now();
                }
            }));
            let writers: Vec<_> = (0..STREAMS)
                .map(|_| {
                    let client = pair.stacks[0].tcp_connect(None, "10.0.0.2:80".parse().unwrap(), TcpOptions::default()).into_stream().unwrap();
                    thread::spawn(move || {
                        write(&client, TOTAL).unwrap();
                        client
                    })
                })
                .collect();
            let readers: Vec<_> = (0..STREAMS)
                .map(|_| {
                    let server = accept(&listener);
                    thread::spawn(move || {
                        let outcome = read(&server);
                        while server.try_shutdown() == Err(Error::WouldBlock) {
                            thread::yield_now();
                        }
                        (server, outcome)
                    })
                })
                .collect();
            let clients: Vec<TcpStream> = writers.into_iter().map(|writer| writer.join().unwrap()).collect();
            let servers: Vec<TcpStream> = readers
                .into_iter()
                .map(|reader| {
                    let (server, outcome) = reader.join().unwrap();
                    assert_eq!(outcome, (TOTAL, None));
                    server
                })
                .collect();
            for client in &clients {
                assert_eq!(read(client), (0, None));
            }
            pair.finish(threads);
            assert_eq!(order.gaps.load(Ordering::Relaxed), 0, "segments were carried in another order than their connections sent them in");
            drop((clients, servers, listener));
            pair.settle();
        },
    );
}

/// Wakes a thread that is parked.
struct Unpark(thread::Thread);

impl std::task::Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// `producers` threads each have a stack answer `each` requests of each of `hosts` hosts of
/// their own, while `consumers` threads take the answers from its port and wait for more.
fn wait_for_packets(producers: u8, hosts: u8, each: u16, consumers: usize) {
    let total = usize::from(producers) * usize::from(hosts) * usize::from(each);
    let (stack, _interface, port) = stack(1, "10.0.0.1");
    let taken = Arc::new(AtomicUsize::new(0));
    // The sequence number the next answer to each host has.
    let next: Arc<shuttle::sync::Mutex<HashMap<u8, u16>>> = Arc::default();
    let waiting: Arc<shuttle::sync::Mutex<Vec<thread::Thread>>> = Arc::default();
    // Each consumer takes what waits and parks until it is woken for more. A packet that woke
    // nobody while every consumer was parked would leave them parked for good, which shuttle
    // reports.
    let consumers: Vec<_> = (0..consumers)
        .map(|_| {
            let (port, taken, next, waiting) = (port.clone(), taken.clone(), next.clone(), waiting.clone());
            thread::spawn(move || {
                waiting.lock().unwrap().push(thread::current());
                let waker = std::task::Waker::from(Arc::new(Unpark(thread::current())));
                let mut cx = std::task::Context::from_waker(&waker);
                let mut outlet = port.outlet();
                loop {
                    outlet.look();
                    while let Some(batch) = outlet.take(Instant::ZERO) {
                        {
                            let mut next = next.lock().unwrap();
                            for packet in batch.packets() {
                                let (host, seq) = (packet.head[19], u16::from_be_bytes([packet.head[26], packet.head[27]]));
                                let expected = next.entry(host).or_insert(0);
                                assert_eq!(seq, *expected, "the answers to host {host} leave in the order of their requests");
                                *expected += 1;
                            }
                        }
                        taken.fetch_add(batch.len(), Ordering::SeqCst);
                    }
                    if taken.load(Ordering::SeqCst) == total {
                        // The others have nothing left to wait for.
                        for thread in waiting.lock().unwrap().iter() {
                            thread.unpark();
                        }
                        return;
                    }
                    if outlet.poll_ready(&mut cx).is_pending() {
                        thread::park();
                    }
                }
            })
        })
        .collect();
    let producers: Vec<_> = (0..producers)
        .map(|producer| {
            let port = port.clone();
            thread::spawn(move || {
                for seq in 0..each {
                    for host in 0..hosts {
                        let from = format!("10.0.0.{}", 10 + producer * hosts + host);
                        let request = tcpip_sim::packet::echo_request(from.parse().unwrap(), "10.0.0.1".parse().unwrap(), 9, seq, b"");
                        port.input(Instant::ZERO, [Received::borrowed(&request)]);
                        thread::yield_now();
                    }
                }
            })
        })
        .collect();
    for thread in producers.into_iter().chain(consumers) {
        thread.join().unwrap();
    }
    assert_eq!((taken.load(Ordering::SeqCst), port.waiting(), stack.memory_used()), (total, 0, 0));
}

#[test]
fn a_thread_that_waits_for_a_packet_is_woken_for_it() {
    // One packet, or one from each of two threads: whichever moment it comes at, between the
    // looks of the threads that wait and their waits.
    check(|| wait_for_packets(1, 1, 1, 1));
    check(|| wait_for_packets(1, 1, 1, 2));
    check(|| wait_for_packets(2, 1, 1, 2));
}

#[test]
fn threads_that_wait_for_packets_are_woken_for_every_one() {
    check(|| wait_for_packets(2, 2, 6, 3));
}
