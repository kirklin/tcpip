//! Long runs: connections that come and go at random, each with its own sizes, pauses and
//! way of ending, and datagrams beside them, over a link that changes what it does to the
//! packets every half minute. Every byte arrives in its place, no connection stands still
//! while it has something to do, memory stays below its limit, and whenever everything has
//! been closed, nothing is left in either stack.
//!
//! A run is four rounds of two and a half minutes of the stacks' time for each of two seeds;
//! `TCPIP_SOAK_ROUNDS` asks for more rounds.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tcpip::random::Numbers;
use tcpip::tcp::{Algorithm, State};
use tcpip::{Datagram, Error, Instant, Interface, ListenOptions, Local, Route, Stack, TcpOptions, TcpStream, UdpOptions};
use tcpip_sim::{Link, World, poll_once};

/// How many connections are at work at a time.
const CONCURRENT: usize = 24;
/// How much memory each stack may count.
const MEMORY: u64 = 48 << 20;
/// How long a round lets new connections begin.
const ROUND: Duration = Duration::from_secs(150);
/// How long a connection with something to do may go without doing any of it.
const STALL: Duration = Duration::from_secs(300);

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// The byte at `offset` of the stream that the connection `flow` carries in one direction.
fn pattern(flow: u64, down: bool, offset: usize) -> u8 {
    (offset as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ (flow as u8).wrapping_mul(31) ^ (offset >> 11) as u8 ^ u8::from(down)
}

fn stream_of(flow: u64, down: bool, len: usize) -> Bytes {
    (0..len).map(|offset| pattern(flow, down, offset)).collect::<Vec<u8>>().into()
}

/// How a connection ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// Both ends write all they have, close, and read to the end.
    Closes,
    /// The client aborts once it has read this many bytes.
    ClientAborts(usize),
    /// The server aborts once it has read this many bytes.
    ServerAborts(usize),
}

/// One end of a connection.
struct End {
    stream: TcpStream,
    unsent: Bytes,
    read: usize,
    expected: usize,
    shut: bool,
    ended: bool,
    /// A reader that takes its time reads one piece and then waits this long.
    pause: Duration,
    reads_at: Instant,
}

impl End {
    fn new(stream: TcpStream, unsent: Bytes, expected: usize, pause: Duration) -> End {
        End { stream, unsent, read: 0, expected, shut: false, ended: false, pause, reads_at: Instant::ZERO }
    }

    /// Writes and reads what can be written and read now. `flow` and `reads_down` say which
    /// bytes this end has to read.
    fn pump(&mut self, now: Instant, flow: u64, reads_down: bool) -> Result<(), Error> {
        while !self.unsent.is_empty() {
            match self.stream.try_send(&mut self.unsent) {
                Ok(_) => {}
                Err(Error::WouldBlock) => break,
                Err(error) => return Err(error),
            }
        }
        if self.unsent.is_empty() && !self.shut {
            match self.stream.try_shutdown() {
                Ok(()) => self.shut = true,
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        while !self.ended && now >= self.reads_at {
            match self.stream.try_recv() {
                Ok(Some(piece)) => {
                    for byte in &piece[..] {
                        assert_eq!(*byte, pattern(flow, reads_down, self.read), "byte {} of connection {flow}, {}", self.read, if reads_down { "down" } else { "up" });
                        self.read += 1;
                    }
                    if !self.pause.is_zero() {
                        self.reads_at = now + self.pause;
                    }
                }
                Ok(None) => {
                    assert_eq!(self.read, self.expected, "connection {flow} ended early");
                    self.ended = true;
                }
                Err(Error::WouldBlock) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.shut && self.ended
    }

    /// The moment a reader that takes its time reads again, if it waits for one.
    fn waits(&self, now: Instant) -> Option<Instant> {
        (!self.ended && self.reads_at > now).then_some(self.reads_at)
    }

    fn mark(&self) -> Mark {
        (self.unsent.len(), self.read, self.shut, self.ended)
    }
}

/// How far one end of a connection has come: what it has left to write, what it has read,
/// whether it has closed and whether its peer has.
type Mark = (usize, usize, bool, bool);

/// A connection from the client stack to the server stack.
struct Flow {
    number: u64,
    client: End,
    server: Option<End>,
    /// What the server writes once it has the connection.
    down: Bytes,
    up_len: usize,
    server_pause: Duration,
    fate: Fate,
    /// Until when the connection is open and silent.
    starts_at: Instant,
    progressed_at: Instant,
    mark: (Mark, Option<Mark>),
}

/// What a link does in one of its moods.
fn mood(number: u64) -> Link {
    match number % 6 {
        0 => Link::with_delay(ms(2)),
        1 => Link { loss: 20_000, ..Link::with_delay(ms(10)) },
        2 => Link { turn_bad: 4_000, turn_good: 250_000, ..Link::with_delay(ms(5)) },
        3 => Link { reorder: 60_000, duplicate: 20_000, jitter: ms(3), ..Link::with_delay(ms(8)) },
        4 => Link { rate: Some(1_000_000), queue: 96 << 10, ..Link::with_delay(ms(15)) },
        _ => Link { loss: 5_000, reorder: 10_000, jitter: ms(20), ..Link::with_delay(ms(60)) },
    }
}

struct Soak {
    link: usize,
    stacks: [Stack; 2],
    numbers: Numbers,
    flows: BTreeMap<u16, Flow>,
    opened: u64,
    finished: [u64; 3],
    most_memory: u64,
}

impl Soak {
    fn new(seed: u64) -> (World, Soak, tcpip::TcpListener) {
        let mut stacks = Vec::new();
        let mut ports = Vec::new();
        for host in 1..=2u8 {
            let stack = Stack::builder().seed([host ^ seed as u8; 32]).memory_limit(MEMORY).build(Instant::ZERO);
            let interface = stack.add_interface(Interface::ip()).unwrap();
            interface.add_address(format!("10.1.0.{host}/24").parse().unwrap()).unwrap();
            stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
            ports.push(interface.port(0));
            stacks.push(stack);
        }
        let mut world = World::new(seed);
        let server = ports.pop().unwrap();
        let link = world.link(ports.pop().unwrap(), server, mood(0), mood(0));
        let listener = stacks[1].tcp_listen(Local::Port(80), ListenOptions { backlog: 64, ..ListenOptions::default() }).unwrap();
        let mut bytes = [0x5au8; 32];
        bytes[..8].copy_from_slice(&seed.to_be_bytes());
        let stacks = [stacks.remove(0), stacks.remove(0)];
        (world, Soak { link, stacks, numbers: Numbers::new(bytes), flows: BTreeMap::new(), opened: 0, finished: [0; 3], most_memory: 0 }, listener)
    }

    /// A length: mostly small, sometimes of some size, now and then large.
    fn len(&mut self) -> usize {
        (match self.numbers.below(100) {
            0..50 => self.numbers.between(1, 2_000),
            50..85 => self.numbers.between(2_000, 100_000),
            _ => self.numbers.between(100_000, 1_500_000),
        }) as usize
    }

    fn pause(&mut self) -> Duration {
        if self.numbers.below(5) == 0 { ms(self.numbers.between(1, 200)) } else { Duration::ZERO }
    }

    fn open(&mut self, now: Instant) {
        let number = self.opened;
        self.opened += 1;
        let (up, down) = (self.len(), self.len());
        let fate = match self.numbers.below(10) {
            0 => Fate::ClientAborts(self.numbers.below(down as u64) as usize),
            1 => Fate::ServerAborts(self.numbers.below(up as u64) as usize),
            _ => Fate::Closes,
        };
        let congestion = match self.numbers.below(3) {
            0 => Algorithm::Cubic,
            1 => Algorithm::Reno,
            _ => Algorithm::Bbr,
        };
        let options = TcpOptions { congestion, nodelay: self.numbers.below(2) == 0, ..TcpOptions::default() };
        let stream = self.stacks[0].tcp_connect(None, "10.1.0.2:80".parse().unwrap(), options).into_stream().unwrap();
        let port = stream.local_addr().unwrap().port();
        let (client_pause, server_pause) = (self.pause(), self.pause());
        let idle = if self.numbers.below(4) == 0 { ms(self.numbers.between(0, 5_000)) } else { Duration::ZERO };
        let client = End::new(stream, stream_of(number, false, up), down, client_pause);
        let mark = (client.mark(), None);
        let flow = Flow { number, client, server: None, down: stream_of(number, true, down), up_len: up, server_pause, fate, starts_at: now + idle, progressed_at: now, mark };
        assert!(self.flows.insert(port, flow).is_none(), "a port that is in use was given out again");
    }

    /// Hands the connections that are ready to their flows.
    fn accept(&mut self, listener: &tcpip::TcpListener) {
        while let Ok(incoming) = listener.try_accept() {
            let port = incoming.peer_addr().port();
            let accepted = poll_once(incoming.accept()).expect("the handshake is done");
            let Some(flow) = self.flows.get_mut(&port) else { continue };
            // One whose client was gone before it was taken says so.
            if let Ok(stream) = accepted {
                flow.server = Some(End::new(stream, flow.down.clone(), flow.up_len, flow.server_pause));
            }
        }
    }

    /// Lets every connection do what it can do now, and takes those away that have ended.
    /// Returns the earliest moment at which one of them wants to go on by itself.
    fn pump(&mut self, now: Instant) -> Option<Instant> {
        let mut ended = Vec::new();
        let mut wakes: Option<Instant> = None;
        let mut wake = |at: Option<Instant>| wakes = [wakes, at].into_iter().flatten().min();
        for (port, flow) in &mut self.flows {
            if now < flow.starts_at {
                flow.progressed_at = now;
                wake(Some(flow.starts_at));
                continue;
            }
            if flow.client.stream.info().state == State::SynSent {
                flow.progressed_at = now;
                continue;
            }
            let number = flow.number;
            let mut failed = flow.client.pump(now, number, true).err().map(|error| ("client", error));
            if let Some(server) = &mut flow.server {
                failed = failed.or(server.pump(now, number, false).err().map(|error| ("server", error)));
            }
            if let Some((end, error)) = failed {
                let server = flow.server.as_ref().map(|server| server.stream.info());
                panic!("connection {number} ({:?}) failed at its {end}: {error}\nclient: {:?}\nserver: {server:?}", flow.fate, flow.client.stream.info());
            }
            let aborts = match flow.fate {
                Fate::ClientAborts(after) if flow.client.read >= after => Some(&flow.client),
                Fate::ServerAborts(after) => flow.server.as_ref().filter(|server| server.read >= after),
                _ => None,
            };
            if let Some(end) = aborts {
                end.stream.abort();
                ended.push((*port, 1 + usize::from(matches!(flow.fate, Fate::ServerAborts(_)))));
                continue;
            }
            if flow.client.done() && flow.server.as_ref().is_some_and(End::done) {
                ended.push((*port, 0));
                continue;
            }
            // Something to do, and nothing done for a long time: the connection stands still.
            let mark = (flow.client.mark(), flow.server.as_ref().map(End::mark));
            if mark != flow.mark {
                flow.mark = mark;
                flow.progressed_at = now;
            }
            wake(flow.client.waits(now));
            wake(flow.server.as_ref().and_then(|server| server.waits(now)));
            if now.since(flow.progressed_at) > STALL {
                let server = flow.server.as_ref().map(|server| server.stream.info());
                panic!("connection {number} ({:?}) has stood still since {:?}; it is {now:?}\nclient: {:?}\nserver: {server:?}", flow.fate, flow.progressed_at, flow.client.stream.info());
            }
        }
        for (port, how) in ended {
            self.flows.remove(&port);
            self.finished[how] += 1;
        }
        wakes
    }

    fn check(&mut self) {
        for stack in &self.stacks {
            let used = stack.memory_used();
            assert!(used <= MEMORY + (1 << 20), "{used} bytes counted");
            self.most_memory = self.most_memory.max(used);
            assert!(stack.connection_count() <= CONCURRENT * 4, "{} connections", stack.connection_count());
        }
    }
}

/// A pair of sockets that send each other datagrams which say what they are.
struct Datagrams {
    sockets: [tcpip::UdpSocket; 2],
    sent: [u64; 2],
    received: [u64; 2],
}

impl Datagrams {
    fn new(stacks: &[Stack; 2]) -> Datagrams {
        let bind = |stack: &Stack| stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
        Datagrams { sockets: [bind(&stacks[0]), bind(&stacks[1])], sent: [0; 2], received: [0; 2] }
    }

    fn pump(&mut self, numbers: &mut Numbers) {
        for from in 0..2 {
            if numbers.below(8) == 0 {
                let to: SocketAddr = format!("10.1.0.{}:53", 2 - from).parse().unwrap();
                let len = numbers.between(1, 1400) as usize;
                let payload = Bytes::from(vec![(len % 251) as u8; len]);
                match self.sockets[from].try_send(&[Datagram::to(to, payload)]) {
                    Ok(taken) => self.sent[from] += taken as u64,
                    Err(Error::WouldBlock) => {}
                    Err(error) => panic!("sending a datagram failed: {error}"),
                }
            }
        }
        self.read();
    }

    /// Reads what has arrived, so that nothing waits in the sockets.
    fn read(&mut self) {
        for end in 0..2 {
            while let Ok(datagram) = self.sockets[end].try_recv() {
                let len = datagram.payload.len();
                assert!(datagram.payload.iter().all(|byte| *byte == (len % 251) as u8), "a datagram of {len} bytes arrived changed");
                self.received[end] += 1;
            }
        }
    }
}

fn soak(seed: u64, rounds: u64) {
    let (mut world, mut soak, listener) = Soak::new(seed);
    let mut datagrams = Datagrams::new(&soak.stacks);
    for round in 0..rounds {
        let begins = world.now();
        let mut opens_at = begins;
        let mut mood_at = begins;
        let mut moods = round * 7;
        // New connections for a while; then those that are at work come to their ends.
        let all_done = world.run(begins + ROUND + Duration::from_secs(3600), |world| {
            let now = world.now();
            if now >= mood_at {
                *world.link_mut(soak.link, false) = mood(moods);
                *world.link_mut(soak.link, true) = mood(moods + 1 + moods / 6);
                moods += 1;
                mood_at = now + Duration::from_secs(30);
            }
            let opening = now < begins + ROUND;
            while opening && soak.flows.len() < CONCURRENT && now >= opens_at {
                soak.open(now);
                opens_at = now + ms(soak.numbers.between(0, 2_000));
            }
            soak.accept(&listener);
            let wakes = soak.pump(now);
            if opening {
                datagrams.pump(&mut soak.numbers);
            }
            soak.check();
            // The moments at which this closure has something to do though no packet
            // arrives and no timer runs out.
            for at in [wakes, Some(mood_at), opening.then_some(opens_at), opening.then_some(begins + ROUND)].into_iter().flatten() {
                world.alarm(at);
            }
            !opening && soak.flows.is_empty()
        });
        assert!(all_done, "round {round}: {} connections have not ended an hour after the last began", soak.flows.len());
        // Nothing is at work: what lingers goes, and nothing is left. A connection that sends
        // again, or probes a window that was closed on it, waits up to two minutes between two
        // tries, and while the link is bad the answers to all of them may be lost: an abort
        // whose reset was lost leaves its peer probing until a reset to one of its probes gets
        // through. Such a connection goes once one does, or gives up when fifteen tries in a
        // row have gone unanswered, less than an hour later.
        let now = world.now();
        let empty = |stacks: &[Stack; 2]| stacks.iter().all(|stack| (stack.connection_count(), stack.memory_used()) == (0, 0));
        world.run(now + Duration::from_secs(3600), |_| {
            datagrams.read();
            empty(&soak.stacks)
        });
        for stack in &soak.stacks {
            assert_eq!((stack.connection_count(), stack.memory_used()), (0, 0), "round {round}: something is left an hour after the last connection ended");
        }
    }
    let [closed, client_aborted, server_aborted] = soak.finished;
    assert_eq!(closed + client_aborted + server_aborted, soak.opened);
    assert!(closed > 20 * rounds && client_aborted > 0 && server_aborted > 0, "{:?} of {}", soak.finished, soak.opened);
    for end in 0..2 {
        assert!(datagrams.received[end] > 0 && datagrams.received[end] <= datagrams.sent[1 - end] * 2, "{:?} sent, {:?} received", datagrams.sent, datagrams.received);
    }
    let (forward, back) = world.stats(soak.link);
    assert!(forward.lost > 0 && back.lost > 0 && forward.reordered > 0 && forward.duplicated > 0, "{forward:?} {back:?}");
    println!(
        "seed {seed}: {} connections ({closed} closed, {client_aborted} aborted by the client, {server_aborted} by the server), {:?} datagrams received of {:?}, at most {} KiB of memory, {:?} of the stacks' time",
        soak.opened,
        datagrams.received,
        datagrams.sent,
        soak.most_memory >> 10,
        world.now() - Instant::ZERO,
    );
}

fn rounds() -> u64 {
    match std::env::var("TCPIP_SOAK_ROUNDS") {
        Ok(rounds) => rounds.parse().expect("a number of rounds"),
        Err(_) => 4,
    }
}

#[test]
fn connections_come_and_go_and_nothing_is_left() {
    soak(1, rounds());
}

#[test]
fn connections_come_and_go_with_other_chances() {
    soak(2, rounds());
}
