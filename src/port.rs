//! A port: where the frames of one packet queue of a device enter the stack, and where the
//! packets for that queue wait to be taken.

use std::collections::VecDeque;
use std::sync::{Arc, PoisonError};
use std::task::{Poll, Waker};

use bytes::Bytes;
use smallvec::SmallVec;
use xtun_wire::{Checksum, Gso};

use crate::ip::{self, Context};
use crate::stack::{IfaceState, Stack};
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::tcp::conn::Flow;
use crate::tcp::demux::Batch;
use crate::tcp::shard::ConnId;
use crate::time::Instant;

/// How many packets [`Port::output`] hands over at a time.
pub const BATCH: usize = 64;

/// A frame from a device.
#[derive(Clone, Debug)]
pub struct Received<'a> {
    /// The bytes: an IP packet, or an Ethernet frame on an Ethernet interface.
    pub data: Data<'a>,
    /// How far the transport checksum is done.
    pub checksum: Checksum,
    /// Set when the frame is a segment that stands for several packets.
    pub gso: Option<Gso>,
}

impl<'a> Received<'a> {
    /// A frame that is lent, with checksums nobody has checked.
    pub fn borrowed(data: &'a [u8]) -> Received<'a> {
        Received { data: Data::Borrowed(data), checksum: Checksum::Unverified, gso: None }
    }

    /// A frame that is handed over and keeps no more memory than its own bytes, with checksums
    /// nobody has checked.
    pub fn owned(bytes: Bytes) -> Received<'static> {
        let memory = bytes.len();
        Received { data: Data::Owned { bytes, memory }, checksum: Checksum::Unverified, gso: None }
    }
}

/// The bytes of a frame.
#[derive(Clone, Debug)]
pub enum Data<'a> {
    /// Lent until `input` returns: what is kept of it is copied.
    Borrowed(&'a [u8]),
    /// Handed over: what is kept of it is a slice of `bytes`. `memory` is how many bytes stay
    /// allocated for as long as any slice lives.
    Owned {
        /// The bytes.
        bytes: Bytes,
        /// How much memory the bytes keep allocated.
        memory: usize,
    },
}

impl Data<'_> {
    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Data::Borrowed(data) => data,
            Data::Owned { bytes, .. } => bytes,
        }
    }
}

/// A packet for a device, in pieces: `head` holds the link, IP and transport headers, `body`
/// the payload, next to `checksum` and `gso`.
pub type Transmit<'a> = xtun_wire::Pieces<'a, Bytes>;

/// A packet that waits in an output queue.
#[derive(Debug)]
pub(crate) struct Queued {
    pub head: SmallVec<[u8; 128]>,
    pub body: SmallVec<[Bytes; 2]>,
    pub checksum: Checksum,
    pub gso: Option<Gso>,
    /// The memory counted for the packet while it waits.
    pub charge: u32,
    /// The connection the packet belongs to, if it is one that counts what it has waiting.
    pub owner: Option<Owner>,
}

/// Whom a packet in an output queue belongs to: whoever counts what it has waiting there.
#[derive(Clone, Debug)]
pub(crate) enum Owner {
    /// A connection, and where it lives.
    Connection { flow: Arc<Flow>, shard: u32, id: ConnId },
    /// A socket that sends datagrams.
    Socket(Arc<Budget>),
}

impl Owner {
    /// Counts `bytes` more as waiting.
    pub fn queued(&self, bytes: u64) {
        match self {
            Owner::Connection { flow, .. } => flow.queued.fetch_add(bytes, Ordering::AcqRel),
            Owner::Socket(budget) => budget.queued.fetch_add(bytes, Ordering::AcqRel),
        };
    }
}

/// What a socket that sends datagrams has waiting in the output queues, against the size of
/// its send buffer.
#[derive(Debug)]
pub(crate) struct Budget {
    queued: AtomicU64,
    limit: u64,
    /// Set while someone waits for room.
    waiting: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl Budget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Budget {
        Budget { queued: AtomicU64::new(0), limit: limit as u64, waiting: AtomicBool::new(false), wakers: Mutex::new(Vec::new()) }
    }

    /// How many bytes wait.
    pub fn queued(&self) -> u64 {
        self.queued.load(Ordering::Acquire)
    }

    /// Whether another packet may be queued.
    pub fn has_room(&self) -> bool {
        self.queued() < self.limit
    }

    /// Whether another packet may be queued; if not, `waker` is woken once one may.
    pub fn wait(&self, waker: &Waker) -> bool {
        if self.has_room() {
            return true;
        }
        let mut wakers = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if !wakers.iter().any(|waiting| waiting.will_wake(waker)) {
            wakers.push(waker.clone());
        }
        self.waiting.store(true, Ordering::Release);
        drop(wakers);
        // The device may have taken the packets in between.
        self.has_room() && {
            self.wake();
            true
        }
    }

    /// Counts `bytes` as gone to the device.
    fn sent(&self, bytes: u64) {
        let left = self.queued.fetch_sub(bytes, Ordering::AcqRel) - bytes;
        if left < self.limit && self.waiting.load(Ordering::Acquire) {
            self.wake();
        }
    }

    /// Wakes everyone who waits for room.
    pub fn wake(&self) {
        self.waiting.store(false, Ordering::Release);
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in wakers {
            waker.wake();
        }
    }
}

impl Queued {
    /// How many bytes the packet has.
    pub fn len(&self) -> usize {
        self.head.len() + self.body.iter().map(Bytes::len).sum::<usize>()
    }
}

/// The output queue of a port.
#[derive(Debug, Default)]
pub(crate) struct PortState {
    queue: Mutex<VecDeque<Queued>>,
    /// How many packets wait, to be read without the lock.
    waiting: AtomicUsize,
    /// Whoever drives the port, when it waits for packets.
    waker: Mutex<Option<Waker>>,
}

impl PortState {
    /// Adds a packet to the queue and returns who is to be woken for it.
    pub fn push(&self, packet: Queued) -> Option<Waker> {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.push_back(packet);
        self.waiting.store(queue.len(), Ordering::Release);
        drop(queue);
        self.waker.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// How many packets wait.
    pub fn len(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// Moves up to [`BATCH`] packets from the queue into `batch`.
    fn take(&self, batch: &mut Vec<Queued>) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let count = queue.len().min(BATCH);
        batch.extend(queue.drain(..count));
        self.waiting.store(queue.len(), Ordering::Release);
    }
}

/// The input and output of one packet queue of a device. A handle; clones are the same port.
#[derive(Clone)]
pub struct Port {
    stack: Stack,
    state: Arc<IfaceState>,
    interface: u32,
    index: usize,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Port").field("interface", &self.interface).field("index", &self.index).field("waiting", &self.waiting()).finish()
    }
}

impl Port {
    pub(crate) fn new(stack: Stack, state: Arc<IfaceState>, interface: u32, index: usize) -> Port {
        Port { stack, state, interface, index }
    }

    /// The stack the port belongs to.
    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// The number of the interface the port belongs to.
    pub fn interface(&self) -> u32 {
        self.interface
    }

    /// Which of the ports of its interface this is.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Hands the stack a batch of frames that the device has read, at the moment `now`.
    /// Everything they lead to happens before the call returns: connections take their
    /// segments and answer, sockets get their datagrams, and what is to be sent waits in the
    /// output queues of the ports it leaves through.
    pub fn input<'a>(&self, now: Instant, frames: impl IntoIterator<Item = Received<'a>>) {
        let mut context = Context::new(&self.stack.inner, now);
        let Some(iface) = context.config.interface(self.interface).cloned() else { return };
        // The frames stay where they are until the batch is done with them: what the batch
        // keeps of a frame that was lent is copied at the end, in one go.
        let frames: Vec<Received<'a>> = frames.into_iter().collect();
        let mut batch = Batch::new();
        for frame in &frames {
            ip::input_frame(&mut context, &iface, self.index, frame, &mut batch);
        }
        batch.run(&mut context);
        drop(frames);
        context.finish();
    }

    /// Hands `write` the packets that wait for the device, in order and up to [`BATCH`] at a
    /// time, until none waits. A batch is the caller's for as long as `write` runs.
    pub fn output(&self, now: Instant, write: &mut dyn FnMut(&[Transmit<'_>])) {
        self.stack.inner.see(now);
        let inner = &self.stack.inner;
        let port = &self.state.ports[self.index];
        let mut batch = Vec::new();
        let mut resumed: Vec<(u32, ConnId)> = Vec::new();
        while port.len() > 0 {
            port.take(&mut batch);
            if batch.is_empty() {
                break;
            }
            let packets: Vec<Transmit<'_>> =
                batch.iter().map(|packet| Transmit { head: &packet.head, body: &packet.body, checksum: packet.checksum, gso: packet.gso }).collect();
            if self.state.taps.active() {
                // Whoever watches the interface sees each packet as it is handed over.
                let mut wakers = Vec::new();
                for packet in &batch {
                    let mut pieces: SmallVec<[&[u8]; 4]> = SmallVec::from_iter([&packet.head[..]]);
                    pieces.extend(packet.body.iter().map(|piece| &piece[..]));
                    self.state.taps.see(&inner.memory, inner.see(now), crate::capture::Direction::Out, &pieces, &mut wakers);
                }
                for waker in wakers {
                    waker.wake();
                }
            }
            write(&packets);
            drop(packets);
            for packet in batch.drain(..) {
                let len = packet.len();
                self.state.counters.sent(len);
                inner.stats.total.sent(len);
                inner.memory.release(u64::from(packet.charge));
                match packet.owner {
                    Some(Owner::Connection { flow, shard, id }) => {
                        // A connection that stopped because too much of its data waited here
                        // goes on once enough of it is gone.
                        let left = flow.queued.fetch_sub(len as u64, Ordering::AcqRel) - len as u64;
                        if flow.waiting.load(Ordering::Acquire) && left <= flow.resume_at.load(Ordering::Acquire) && flow.waiting.swap(false, Ordering::AcqRel) {
                            resumed.push((shard, id));
                        }
                    }
                    // Whoever waits to send on the socket goes on.
                    Some(Owner::Socket(budget)) => budget.sent(len as u64),
                    None => {}
                }
            }
            if !resumed.is_empty() {
                let mut context = Context::new(inner, now);
                for (shard, id) in resumed.drain(..) {
                    let mut shard = context.shard(shard as usize);
                    if let Some(conn) = shard.take(id) {
                        shard.settle(&mut context, conn);
                    }
                }
                context.finish();
            }
        }
    }

    /// How many packets wait for the device.
    pub fn waiting(&self) -> usize {
        self.state.ports[self.index].len()
    }

    /// Ready once a packet waits for the device; until then whoever polls is woken when one
    /// arrives.
    pub fn poll_output(&self, cx: &mut std::task::Context<'_>) -> Poll<()> {
        let port = &self.state.ports[self.index];
        if port.len() > 0 {
            return Poll::Ready(());
        }
        let mut waker = port.waker.lock().unwrap_or_else(PoisonError::into_inner);
        if port.len() > 0 {
            return Poll::Ready(());
        }
        match &mut *waker {
            Some(waiting) if waiting.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}
