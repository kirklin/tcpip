//! The other end of a connection in a script: it keeps count of the sequence numbers, so a
//! script says what a segment carries and not where it lies.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use tcpip::wire::tcp::{Flags, Options};

use crate::packet::{Segment, Tcp, Transport};
use crate::script::Script;

/// Where the segments of a peer go and where the answers to them come from: the stack of a
/// script, or whatever a [`Target`](crate::target::Target) stands for.
pub trait Wire {
    /// The time in milliseconds, which a peer that sends timestamps counts from.
    fn millis(&self) -> u32;

    /// Hands over a packet.
    fn inject(&mut self, packet: &[u8]);

    /// The next TCP segment that was sent, and the addresses it travels between.
    ///
    /// # Panics
    ///
    /// When there is none.
    fn next_segment(&mut self) -> (IpAddr, IpAddr, Segment);
}

impl Wire for Script {
    fn millis(&self) -> u32 {
        self.now().as_millis() as u32
    }

    fn inject(&mut self, packet: &[u8]) {
        Script::inject(self, packet);
    }

    fn next_segment(&mut self) -> (IpAddr, IpAddr, Segment) {
        let parsed = self.expect();
        let Transport::Tcp(segment) = parsed.transport else { panic!("the stack sent {parsed:?}") };
        (parsed.src, parsed.dst, segment)
    }
}

/// Polls a future once and returns what it gave, if it was ready.
pub fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// What a future gives that is ready at once.
///
/// # Panics
///
/// When the future is not ready.
pub fn now<F: Future>(future: F) -> F::Output {
    poll_once(future).expect("the future is ready")
}

/// The peer of a connection of the stack under test.
#[derive(Clone, Debug)]
pub struct Peer {
    /// The peer's end.
    pub addr: SocketAddr,
    /// The stack's end.
    pub stack: SocketAddr,
    /// The next sequence number the peer sends.
    pub seq: u32,
    /// The next sequence number the peer expects from the stack.
    pub ack: u32,
    /// The window field of the segments the peer sends.
    pub window: u16,
    /// The MSS the peer names in its SYN.
    pub mss: Option<u16>,
    /// The window scale the peer names in its SYN.
    pub wscale: Option<u8>,
    /// Whether the peer permits SACK in its SYN.
    pub sack: bool,
    /// Whether the peer sends timestamps.
    pub timestamps: bool,
    /// The latest timestamp of the stack, which the peer echoes.
    pub ts_recent: u32,
}

impl Peer {
    /// A peer at `addr` of a connection to or from `stack`. Its sequence numbers start at
    /// 1000, its window is 65,535 and its SYN names an MSS of 1460 and nothing else.
    pub fn new(addr: &str, stack: &str) -> Peer {
        Peer {
            addr: addr.parse().expect("an address and port"),
            stack: stack.parse().expect("an address and port"),
            seq: 1000,
            ack: 0,
            window: 65_535,
            mss: Some(1460),
            wscale: None,
            sack: false,
            timestamps: false,
            ts_recent: 0,
        }
    }

    /// A peer at 10.0.0.2:40000 of a connection to or from port `port` of the stack of a
    /// script.
    pub fn v4(port: u16) -> Peer {
        Peer::new(&format!("{}:40000", Script::PEER_V4), &format!("{}:{port}", Script::LOCAL_V4))
    }

    /// A peer at `[fd00::2]:40000` of a connection to or from port `port` of the stack of a
    /// script.
    pub fn v6(port: u16) -> Peer {
        Peer::new(&format!("[{}]:40000", Script::PEER_V6), &format!("[{}]:{port}", Script::LOCAL_V6))
    }

    /// The timestamp of the peer at the present moment of a script.
    pub fn timestamp<W: Wire + ?Sized>(&self, script: &W) -> u32 {
        script.millis().wrapping_add(5000)
    }

    /// A segment at the sequence numbers the peer is at.
    pub fn segment<W: Wire + ?Sized>(&self, script: &W, flags: Flags, data: &[u8]) -> Tcp {
        let mut tcp = Tcp::new(self.addr, self.stack);
        tcp.seq = self.seq;
        tcp.ack = if flags.contains(Flags::ACK) { self.ack } else { 0 };
        tcp.flags = flags;
        tcp.window = self.window;
        tcp.data = data.to_vec();
        if flags.contains(Flags::SYN) {
            tcp.options = Options { mss: self.mss, window_scale: self.wscale, sack_permitted: self.sack, ..Options::default() };
        }
        if self.timestamps && !flags.contains(Flags::RST) {
            tcp.options.timestamp = Some((self.timestamp(script), self.ts_recent));
        }
        tcp
    }

    /// Sends the stack a segment at the sequence numbers the peer is at, and moves on by
    /// what the segment takes.
    pub fn send<W: Wire + ?Sized>(&mut self, script: &mut W, flags: Flags, data: &[u8]) {
        let tcp = self.segment(script, flags, data);
        script.inject(&tcp.build());
        self.seq = self.seq.wrapping_add(data.len() as u32 + u32::from(flags.contains(Flags::SYN)) + u32::from(flags.contains(Flags::FIN)));
    }

    /// The next packet the stack has sent: a segment of this connection. What it carries in
    /// order counts as received.
    ///
    /// # Panics
    ///
    /// When the stack has sent nothing, or something else.
    pub fn expect<W: Wire + ?Sized>(&mut self, script: &mut W) -> Segment {
        let (src, dst, segment) = script.next_segment();
        assert_eq!((src, segment.src_port), (self.stack.ip(), self.stack.port()), "the segment comes from the stack's end");
        assert_eq!((dst, segment.dst_port), (self.addr.ip(), self.addr.port()), "the segment goes to the peer's end");
        if segment.flags.contains(Flags::SYN) {
            self.ack = segment.seq;
        }
        if segment.seq == self.ack {
            self.ack = self.ack.wrapping_add(segment.seq_len());
        }
        if let Some((value, _)) = segment.options.timestamp {
            self.ts_recent = value;
        }
        segment
    }

    /// Opens a connection to a port the stack listens on: the SYN, the stack's answer, the
    /// acknowledgment. Returns the stack's answer.
    pub fn open<W: Wire + ?Sized>(&mut self, script: &mut W) -> Segment {
        self.send(script, Flags::SYN, b"");
        let answer = self.expect(script);
        assert_eq!(answer.flags, Flags::SYN | Flags::ACK, "the stack answers the SYN");
        assert_eq!(answer.ack, self.seq);
        self.send(script, Flags::ACK, b"");
        answer
    }

    /// Takes a connection that the stack opens: its SYN, the peer's answer, the stack's
    /// acknowledgment. Returns the stack's SYN. A SYN may ask for ECN with ECE and CWR (RFC
    /// 3168, section 6.1.1); the peer's answer does not take it up.
    pub fn take<W: Wire + ?Sized>(&mut self, script: &mut W) -> Segment {
        let syn = self.expect(script);
        assert_eq!(syn.flags.without(Flags::ECE | Flags::CWR), Flags::SYN, "the stack sends a SYN");
        self.send(script, Flags::SYN | Flags::ACK, b"");
        let ack = self.expect(script);
        assert_eq!((ack.flags, ack.ack), (Flags::ACK, self.seq), "the stack acknowledges the answer");
        syn
    }
}
