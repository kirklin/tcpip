//! Several stacks joined by links that delay, lose, reorder, duplicate and corrupt packets, on
//! a clock that jumps from one event to the next. A run is decided by its seed: the same seed
//! gives the same run, packet for packet.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Duration;

use tcpip::random::Numbers;
use tcpip::{Instant, Port, Received, Stack};

use crate::packet::Sent;

/// What a link does to the packets that cross it in one direction.
#[derive(Clone, Debug)]
pub struct Link {
    /// How long a packet takes.
    pub delay: Duration,
    /// How much longer a packet may take, by chance.
    pub jitter: Duration,
    /// How many bytes a second the link carries; packets wait in a queue for their turn.
    pub rate: Option<u64>,
    /// How many bytes may wait for their turn; a packet that finds the queue full is lost.
    pub queue: usize,
    /// How likely a packet is lost, in millionths.
    pub loss: u32,
    /// How likely the link turns bad at a packet, in millionths. A bad link loses every packet
    /// until it turns good again.
    pub turn_bad: u32,
    /// How likely a bad link turns good at a packet, in millionths.
    pub turn_good: u32,
    /// How likely a packet is held back and overtaken by those behind it, in millionths.
    pub reorder: u32,
    /// How long a packet that is held back is held.
    pub reorder_delay: Duration,
    /// How likely a packet arrives twice, in millionths.
    pub duplicate: u32,
    /// How likely a bit of a packet is flipped, in millionths.
    pub corrupt: u32,
    /// The largest packet the link carries; larger ones are lost.
    pub mtu: usize,
}

impl Default for Link {
    fn default() -> Link {
        Link {
            delay: Duration::from_millis(1),
            jitter: Duration::ZERO,
            rate: None,
            queue: 256 << 10,
            loss: 0,
            turn_bad: 0,
            turn_good: 1_000_000,
            reorder: 0,
            reorder_delay: Duration::from_millis(5),
            duplicate: 0,
            corrupt: 0,
            mtu: 65_535,
        }
    }
}

impl Link {
    /// A link that takes `delay` and does nothing else to its packets.
    pub fn with_delay(delay: Duration) -> Link {
        Link { delay, ..Link::default() }
    }
}

/// What a link has done so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Packets that went in.
    pub sent: u64,
    /// Packets that came out, duplicates included.
    pub delivered: u64,
    /// Packets that were lost by chance or while the link was bad.
    pub lost: u64,
    /// Packets that found the queue full or were too large.
    pub dropped: u64,
    /// Packets that were held back.
    pub reordered: u64,
    /// Packets that arrived twice.
    pub duplicated: u64,
    /// Packets that had a bit flipped.
    pub corrupted: u64,
}

/// One direction of a link while a world runs.
struct Direction {
    link: Link,
    to: usize,
    stats: LinkStats,
    bad: bool,
    /// When the link is done sending what waits in its queue.
    busy_until: Instant,
}

/// A packet on its way.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Arrival {
    at: Instant,
    /// Packets that arrive at the same moment arrive in the order they were sent.
    order: u64,
    to: usize,
    bytes: Vec<u8>,
}

/// Stacks and the links between their ports.
pub struct World {
    now: Instant,
    ports: Vec<Port>,
    stacks: Vec<Stack>,
    /// The direction that leaves each port, if the port is linked.
    directions: Vec<Option<Direction>>,
    arrivals: BinaryHeap<Reverse<Arrival>>,
    /// Moments at which whoever runs the world wants to look again.
    alarms: BinaryHeap<Reverse<Instant>>,
    numbers: Numbers,
    order: u64,
}

impl World {
    /// An empty world whose chances follow from `seed`.
    pub fn new(seed: u64) -> World {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_be_bytes());
        World { now: Instant::ZERO, ports: Vec::new(), stacks: Vec::new(), directions: Vec::new(), arrivals: BinaryHeap::new(), alarms: BinaryHeap::new(), numbers: Numbers::new(bytes), order: 0 }
    }

    /// What time it is.
    pub fn now(&self) -> Instant {
        self.now
    }

    fn add(&mut self, port: Port) -> usize {
        if !self.stacks.iter().any(|stack| stack.same(port.stack())) {
            self.stacks.push(port.stack().clone());
        }
        self.ports.push(port);
        self.directions.push(None);
        self.ports.len() - 1
    }

    /// Joins two ports: what leaves `a` crosses `forward` and enters `b`, what leaves `b`
    /// crosses `back` and enters `a`. Returns the number of the link, for [`World::stats`].
    pub fn link(&mut self, a: Port, b: Port, forward: Link, back: Link) -> usize {
        let (a, b) = (self.add(a), self.add(b));
        self.directions[a] = Some(Direction { link: forward, to: b, stats: LinkStats::default(), bad: false, busy_until: Instant::ZERO });
        self.directions[b] = Some(Direction { link: back, to: a, stats: LinkStats::default(), bad: false, busy_until: Instant::ZERO });
        a
    }

    /// What the two directions of a link have done.
    pub fn stats(&self, link: usize) -> (LinkStats, LinkStats) {
        let stats = |port: usize| self.directions[port].as_ref().map(|direction| direction.stats).unwrap_or_default();
        (stats(link), stats(link + 1))
    }

    /// The link that leaves a port, to change what it does while the world runs.
    pub fn link_mut(&mut self, link: usize, back: bool) -> &mut Link {
        &mut self.directions[link + usize::from(back)].as_mut().expect("a link").link
    }

    fn chance(&mut self, millionths: u32) -> bool {
        millionths > 0 && self.numbers.below(1_000_000) < u64::from(millionths)
    }

    /// Sends a packet that left `port` across its link.
    fn cross(&mut self, port: usize, mut bytes: Vec<u8>) {
        let now = self.now;
        let Some(direction) = self.directions[port].as_ref() else { return };
        let link = direction.link.clone();
        let (turn, lost, reorder, duplicate, corrupt) = (
            self.chance(if direction.bad { link.turn_good } else { link.turn_bad }),
            self.chance(link.loss),
            self.chance(link.reorder),
            self.chance(link.duplicate),
            self.chance(link.corrupt),
        );
        let jitter = if link.jitter.is_zero() { Duration::ZERO } else { Duration::from_nanos(self.numbers.below(link.jitter.as_nanos() as u64 + 1)) };
        let flipped = self.numbers.below(bytes.len().max(1) as u64 * 8);
        let direction = self.directions[port].as_mut().expect("the link was just looked at");
        direction.stats.sent += 1;
        if turn {
            direction.bad = !direction.bad;
        }
        if bytes.len() > link.mtu {
            direction.stats.dropped += 1;
            return;
        }
        if direction.bad || lost {
            direction.stats.lost += 1;
            return;
        }
        // The queue: a packet leaves when those before it have left.
        let mut leaves = now;
        if let Some(rate) = link.rate {
            let waiting = direction.busy_until.since(now);
            let backlog = (waiting.as_nanos() * u128::from(rate) / 1_000_000_000) as usize;
            if backlog + bytes.len() > link.queue {
                direction.stats.dropped += 1;
                return;
            }
            let takes = Duration::from_nanos((bytes.len() as u128 * 1_000_000_000 / u128::from(rate.max(1))) as u64);
            leaves = direction.busy_until.max(now) + takes;
            direction.busy_until = leaves;
        }
        let mut at = leaves + link.delay + jitter;
        if reorder {
            direction.stats.reordered += 1;
            at += link.reorder_delay;
        }
        if corrupt && !bytes.is_empty() {
            direction.stats.corrupted += 1;
            bytes[(flipped / 8) as usize] ^= 1 << (flipped % 8);
        }
        let to = direction.to;
        let copies = if duplicate {
            direction.stats.duplicated += 1;
            2
        } else {
            1
        };
        direction.stats.delivered += copies;
        for _ in 0..copies {
            self.order += 1;
            self.arrivals.push(Reverse(Arrival { at, order: self.order, to, bytes: bytes.clone() }));
        }
    }

    /// Takes what every port has to send and sends it across the links.
    fn collect(&mut self) {
        for index in 0..self.ports.len() {
            let mut packets = Vec::new();
            self.ports[index].output(self.now, &mut |batch| {
                for packet in batch {
                    let Some(gso) = packet.gso else {
                        packets.push(Sent::of(packet).bytes);
                        continue;
                    };
                    // A segment for the device to cut: the link carries the packets it
                    // stands for, cut the way a device of xtun cuts them.
                    let mut whole = packet.head.to_vec();
                    for piece in packet.body {
                        whole.extend_from_slice(piece);
                    }
                    let mut frame = xtun_wire::Frame::new(&mut whole, packet.checksum, Some(gso)).expect("a segment that can be cut as it is marked");
                    let mut cut = frame.segments();
                    while let Some(mut each) = cut.next() {
                        each.complete_checksum();
                        packets.push(each.data().to_vec());
                    }
                }
            });
            for packet in packets {
                self.cross(index, packet);
            }
        }
    }

    /// Asks for `at` to be a moment at which something happens, though no packet arrives and
    /// no timer of a stack runs out then: an application that waits has its turn.
    pub fn alarm(&mut self, at: Instant) {
        if at > self.now && self.alarms.peek().is_none_or(|Reverse(next)| at < *next) {
            self.alarms.push(Reverse(at));
        }
    }

    /// The next moment at which something happens, if anything is to happen at all.
    pub fn next(&self) -> Option<Instant> {
        let arrival = self.arrivals.peek().map(|Reverse(arrival)| arrival.at);
        let timer = self.stacks.iter().filter_map(Stack::next_timer).min();
        let alarm = self.alarms.peek().map(|Reverse(at)| *at);
        [arrival, timer, alarm].into_iter().flatten().min()
    }

    /// Lets what the stacks have to send now cross the links, without moving time. To be
    /// called after the sockets of a stack were used.
    pub fn settle(&mut self) {
        self.collect();
    }

    /// Moves time to the next moment at which something happens, and lets it happen: packets
    /// arrive, timers run out, and what the stacks send in answer starts to cross the links.
    /// Returns whether anything was left to happen.
    pub fn step(&mut self) -> bool {
        self.collect();
        let Some(next) = self.next() else { return false };
        self.now = self.now.max(next);
        let now = self.now;
        while self.alarms.peek().is_some_and(|Reverse(at)| *at <= now) {
            self.alarms.pop();
        }
        // Everything that arrives at one port at this moment is one batch.
        let mut batches: Vec<(usize, Vec<Vec<u8>>)> = Vec::new();
        while self.arrivals.peek().is_some_and(|Reverse(arrival)| arrival.at <= now) {
            let Reverse(arrival) = self.arrivals.pop().expect("an arrival was just seen");
            match batches.iter_mut().find(|(port, _)| *port == arrival.to) {
                Some((_, batch)) => batch.push(arrival.bytes),
                None => batches.push((arrival.to, vec![arrival.bytes])),
            }
        }
        for (port, batch) in &batches {
            self.ports[*port].input(now, batch.iter().map(|packet| Received::borrowed(packet)));
        }
        for stack in &self.stacks {
            stack.advance(now);
        }
        self.collect();
        true
    }

    /// Runs until `done` says so or nothing is left to happen. `done` is asked after every
    /// step, and what it does to the sockets of the stacks takes effect at once. Returns
    /// whether `done` said so.
    pub fn run(&mut self, limit: Instant, mut done: impl FnMut(&mut World) -> bool) -> bool {
        loop {
            if done(self) {
                return true;
            }
            self.settle();
            if self.next().is_none_or(|next| next > limit) || !self.step() {
                return done(self);
            }
        }
    }
}
