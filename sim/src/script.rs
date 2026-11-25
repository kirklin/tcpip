//! Packet scripts: one stack with one interface, a clock that moves only when the script says
//! so, packets put in and packets expected out.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use tcpip::{Instant, Interface, InterfaceBuilder, ListenOptions, Local, Port, Received, Route, Stack, TcpListener, TcpStream};

use crate::packet::{Parsed, Sent};
use crate::peer::{Peer, now};

/// A stack under test and what it has sent.
pub struct Script {
    /// The stack.
    pub stack: Stack,
    /// Its one interface, with the addresses [`Script::LOCAL_V4`] and [`Script::LOCAL_V6`].
    pub interface: Interface,
    /// The one port of the interface.
    pub port: Port,
    /// Listeners that live as long as the script.
    pub listeners: Vec<TcpListener>,
    now: Instant,
    sent: VecDeque<(Instant, Sent)>,
}

impl Default for Script {
    fn default() -> Script {
        Script::new()
    }
}

impl Script {
    /// The IPv4 address of the stack, in `10.0.0.0/24`.
    pub const LOCAL_V4: &'static str = "10.0.0.1";
    /// The IPv6 address of the stack, in `fd00::/64`.
    pub const LOCAL_V6: &'static str = "fd00::1";
    /// An IPv4 address on the link of the stack.
    pub const PEER_V4: &'static str = "10.0.0.2";
    /// An IPv6 address on the link of the stack.
    pub const PEER_V6: &'static str = "fd00::2";

    /// A stack with an interface of IP packets and an MTU of 1500.
    pub fn new() -> Script {
        Script::with(Interface::ip())
    }

    /// A stack with the interface that `builder` describes. The interface has the two local
    /// addresses and every destination is routed through it.
    pub fn with(builder: InterfaceBuilder) -> Script {
        Script::with_seed([0x5a; 32], builder)
    }

    /// The same, with a stack that derives its random choices from `seed`.
    pub fn with_seed(seed: [u8; 32], builder: InterfaceBuilder) -> Script {
        Script::with_stack(Stack::builder().seed(seed), builder)
    }

    /// The same, with the stack that `stack` describes.
    pub fn with_stack(stack: tcpip::Builder, builder: InterfaceBuilder) -> Script {
        let now = Instant::ZERO;
        let stack = stack.build(now);
        let interface = stack.add_interface(builder).expect("a valid interface");
        interface.add_address(format!("{}/24", Script::LOCAL_V4).parse().unwrap()).unwrap();
        interface.add_address(format!("{}/64", Script::LOCAL_V6).parse().unwrap()).unwrap();
        stack.add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface)).unwrap();
        stack.add_route("::/0".parse().unwrap(), Route::through(&interface)).unwrap();
        let port = interface.port(0);
        Script { stack, interface, port, listeners: Vec::new(), now, sent: VecDeque::new() }
    }

    /// A stack that listens on port 80 with `options`, a peer that `configure` has set up and
    /// that has opened a connection to it, and the stream of that connection.
    pub fn established_with(options: ListenOptions, configure: impl FnOnce(&mut Peer)) -> (Script, Peer, TcpStream) {
        let mut script = Script::new();
        let listener = script.stack.tcp_listen(Local::Port(80), options).expect("port 80 is free");
        let mut peer = Peer::v4(80);
        configure(&mut peer);
        peer.open(&mut script);
        let stream = now(now(listener.accept()).expect("a connection is ready").accept()).expect("the handshake is done");
        script.listeners.push(listener);
        script.expect_nothing();
        (script, peer, stream)
    }

    /// A stack that listens on port 80, a peer that has opened a connection to it, and the
    /// stream of that connection.
    pub fn established() -> (Script, Peer, TcpStream) {
        Script::established_with(ListenOptions::default(), |_| {})
    }

    /// Writes `data` to a stream, which has to take all of it, and takes what the stack sends
    /// for it.
    pub fn write(&mut self, stream: &TcpStream, data: &[u8]) {
        let mut bytes = bytes::Bytes::copy_from_slice(data);
        assert_eq!(stream.try_send(&mut bytes), Ok(data.len()), "the stream takes all of the data");
        self.collect();
    }

    /// Everything a stream has to read now.
    pub fn read(&mut self, stream: &TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        while let Ok(Some(piece)) = stream.try_recv() {
            data.extend_from_slice(&piece);
        }
        self.collect();
        data
    }

    /// The IPv4 address of the stack.
    pub fn local_v4() -> IpAddr {
        Script::LOCAL_V4.parse().unwrap()
    }

    /// The IPv6 address of the stack.
    pub fn local_v6() -> IpAddr {
        Script::LOCAL_V6.parse().unwrap()
    }

    /// An IPv4 address on the link of the stack.
    pub fn peer_v4() -> IpAddr {
        Script::PEER_V4.parse().unwrap()
    }

    /// An IPv6 address on the link of the stack.
    pub fn peer_v6() -> IpAddr {
        Script::PEER_V6.parse().unwrap()
    }

    /// What time it is.
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Takes what the stack has to send, stamped with the present moment.
    pub fn collect(&mut self) {
        let (now, sent) = (self.now, &mut self.sent);
        self.port.output(now, &mut |packets| {
            for packet in packets {
                sent.push_back((now, Sent::of(packet)));
            }
        });
    }

    /// Moves time on to `at`, stopping at every moment the stack has something to do.
    pub fn run_until(&mut self, at: Instant) {
        assert!(at >= self.now, "time does not go back");
        while let Some(timer) = self.stack.next_timer().filter(|timer| *timer <= at) {
            self.now = self.now.max(timer);
            self.stack.advance(self.now);
            self.collect();
        }
        self.now = at;
        self.stack.advance(at);
        self.collect();
    }

    /// Moves time on to the next moment the stack has something to do, or to `limit` if that
    /// comes first.
    pub fn run_next(&mut self, limit: Instant) {
        let next = self.stack.next_timer().map_or(limit, |timer| timer.min(limit)).max(self.now);
        self.now = next;
        self.stack.advance(next);
        self.collect();
    }

    /// Moves time on by `duration`.
    pub fn sleep(&mut self, duration: Duration) {
        self.run_until(self.now + duration);
    }

    /// Hands the stack a packet that is lent to it, as it is.
    pub fn inject(&mut self, packet: &[u8]) {
        self.inject_all([Received::borrowed(packet)]);
    }

    /// Hands the stack a batch of frames.
    pub fn inject_all<'a>(&mut self, frames: impl IntoIterator<Item = Received<'a>>) {
        self.port.input(self.now, frames);
        self.collect();
    }

    /// Whether the stack has sent a packet that the script has not looked at.
    pub fn next_sent_pending(&self) -> bool {
        !self.sent.is_empty()
    }

    /// The next packet the stack has sent, with the moment it was sent, if there is one.
    pub fn next_sent(&mut self) -> Option<(Instant, Sent)> {
        self.sent.pop_front()
    }

    /// The next packet the stack has sent, read.
    ///
    /// # Panics
    ///
    /// When the stack has sent nothing more.
    pub fn expect(&mut self) -> Parsed {
        let (_, sent) = self.sent.pop_front().expect("the stack has sent a packet");
        sent.parse()
    }

    /// Checks that the stack has sent nothing more.
    ///
    /// # Panics
    ///
    /// When it has.
    pub fn expect_nothing(&mut self) {
        if let Some((at, sent)) = self.sent.front() {
            panic!("the stack sent a packet at {at:?}: {:?}", sent.parse());
        }
    }
}
