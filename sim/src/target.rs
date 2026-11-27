//! What a script of spec-determined behaviour runs against: a stack in this process, on a
//! clock of the script's own, or the TCP of the system's kernel behind a TUN interface, on
//! the clock on the wall. A script that passes on both expects what the specifications say
//! and nothing of its own.
//!
//! The script plays a host next to the target: it hands the target the packets of that
//! host, reads what the target sends to it, and calls the target's sockets.

use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use tcpip::{Error, Interface, ListenOptions, Local, TcpListener, TcpOptions, TcpStream};

use crate::packet::{Segment, segment_of};
use crate::peer::{Peer, Wire, now, poll_once};
use crate::script::Script;

/// How long a script waits for what has to happen: for a segment, a connection, data.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// How long a script waits for what a TCP sends when one of its timers runs out: a segment
/// sent again, a probe of a closed window. OpenBSD gives a connection whose round trip it has
/// not measured six seconds before it sends again, BSD systems probe a window five seconds
/// after it closed.
pub const TIMER: Duration = Duration::from_secs(15);

/// What a TCP does with a segment that RFC 5961 is about: a reset or a SYN that lies in the
/// receive window of a connection but not at the next sequence number it expects. RFC 9293
/// (section 3.10.7.4) leaves it to the implementation whether to follow RFC 5961.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stray {
    /// It sends a challenge acknowledgment, and the connection goes on (RFC 5961).
    Challenged,
    /// It drops the segment without a word, and the connection goes on.
    Ignored,
    /// It does what the segment says: the connection ends, and a SYN is answered with a reset
    /// (RFC 9293 without RFC 5961).
    Obeyed,
}

/// Why a connection of the target failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The peer reset it.
    Reset,
    /// The peer refused to open it.
    Refused,
    /// The peer did not answer in time.
    TimedOut,
    /// Anything else.
    Other,
}

/// What reading from a connection of the target gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// Data that has arrived.
    Data(Vec<u8>),
    /// The peer has closed its direction and everything it sent has been read.
    End,
    /// Nothing, for as long as the script waited.
    Nothing,
    /// The connection has failed.
    Failed(Failure),
}

/// A TCP under test and the sockets of its application.
pub trait Target: Wire {
    /// The address of the target.
    fn local(&self) -> IpAddr;

    /// The address of the host the script plays.
    fn peer(&self) -> IpAddr;

    /// The port of the host the script plays, at its end of the connections of a script.
    fn peer_port(&self) -> u16 {
        40_000
    }

    /// What the TCP does with a reset in the window that is not at the next expected sequence
    /// number.
    fn stray_reset(&self) -> Stray {
        Stray::Challenged
    }

    /// What the TCP does with a SYN in the window of an open connection.
    fn stray_syn(&self) -> Stray {
        Stray::Challenged
    }

    /// The next TCP segment the target sends to the script's host within `within`, and the
    /// addresses it travels between.
    fn segment_within(&mut self, within: Duration) -> Option<(IpAddr, IpAddr, Segment)>;

    /// Listens on a port of the target. Returns the number of the listener.
    fn listen(&mut self, port: u16) -> usize;

    /// The next connection of a listener, if one is ready within `within`. Returns the
    /// number of the connection.
    fn accept(&mut self, listener: usize, within: Duration) -> Option<usize>;

    /// Begins to open a connection from a port of the target to `peer`, without waiting for
    /// it. Returns the number of the connection.
    fn connect(&mut self, local_port: u16, peer: SocketAddr) -> usize;

    /// Waits up to `within` for a connection that is being opened: whether it is open or has
    /// failed, if one of the two has happened by then.
    fn opened(&mut self, connection: usize, within: Duration) -> Option<Result<(), Failure>>;

    /// Waits for a connection that is being opened: until it is open, or has failed.
    ///
    /// # Panics
    ///
    /// When neither has happened after [`PATIENCE`].
    fn connected(&mut self, connection: usize) -> Result<(), Failure> {
        self.opened(connection, PATIENCE).unwrap_or_else(|| panic!("the connection is neither open nor has it failed after {PATIENCE:?}"))
    }

    /// Writes to a connection. Returns how many bytes it took.
    fn write(&mut self, connection: usize, data: &[u8]) -> Result<usize, Failure>;

    /// Reads from a connection, waiting up to `within` for something to read.
    fn read(&mut self, connection: usize, within: Duration) -> Read;

    /// Closes the sending direction of a connection.
    fn shutdown(&mut self, connection: usize);

    /// Ends a connection at once, without the closing handshake.
    fn abort(&mut self, connection: usize);

    /// Closes a connection and lets go of it.
    fn close(&mut self, connection: usize);

    /// Lets `duration` pass.
    ///
    /// # Panics
    ///
    /// When the target sends the script's host a TCP segment meanwhile.
    fn quiet(&mut self, duration: Duration) {
        if let Some((_, _, segment)) = self.segment_within(duration) {
            panic!("the target sent {segment:?}");
        }
    }

    /// The script's end of a connection with a port of the target, at
    /// [`peer_port`](Target::peer_port) of the script's host.
    fn remote(&self, port: u16) -> Peer {
        Peer::new(&SocketAddr::new(self.peer(), self.peer_port()).to_string(), &SocketAddr::new(self.local(), port).to_string())
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        match error {
            Error::ConnectionReset => Failure::Reset,
            Error::ConnectionRefused => Failure::Refused,
            Error::TimedOut => Failure::TimedOut,
            _ => Failure::Other,
        }
    }
}

/// A stack in this process as the target of a script. Time passes only while the script
/// waits for something, and then no further than it has to.
pub struct StackTarget {
    script: Script,
    listeners: Vec<TcpListener>,
    connections: Vec<Option<TcpStream>>,
}

impl Default for StackTarget {
    fn default() -> StackTarget {
        StackTarget::new()
    }
}

impl StackTarget {
    /// A stack with an interface of IP packets, at [`Script::LOCAL_V4`]; the script plays
    /// the host at [`Script::PEER_V4`].
    pub fn new() -> StackTarget {
        StackTarget { script: Script::with(Interface::ip()), listeners: Vec::new(), connections: Vec::new() }
    }

    /// What every connection of the target is opened with: data leaves when it is written,
    /// as it does from the sockets the kernel is given.
    fn options() -> TcpOptions {
        TcpOptions { nodelay: true, ..TcpOptions::default() }
    }

    fn stream(&self, connection: usize) -> &TcpStream {
        self.connections[connection].as_ref().expect("the connection has not been closed")
    }

    fn keep(&mut self, stream: TcpStream) -> usize {
        self.connections.push(Some(stream));
        self.connections.len() - 1
    }

    /// Waits until `ready` gives something or `within` has passed, moving time on from one
    /// moment the stack has something to do to the next.
    fn wait<T>(&mut self, within: Duration, mut ready: impl FnMut(&mut StackTarget) -> Option<T>) -> Option<T> {
        let deadline = self.script.now() + within;
        loop {
            if let Some(found) = ready(self) {
                return Some(found);
            }
            if self.script.now() >= deadline {
                return None;
            }
            self.script.run_next(deadline);
        }
    }
}

impl Wire for StackTarget {
    fn millis(&self) -> u32 {
        self.script.now().as_millis() as u32
    }

    fn inject(&mut self, packet: &[u8]) {
        self.script.inject(packet);
    }

    fn next_segment(&mut self) -> (IpAddr, IpAddr, Segment) {
        self.segment_within(PATIENCE).unwrap_or_else(|| panic!("the stack sent no segment in {PATIENCE:?}"))
    }
}

impl Target for StackTarget {
    fn local(&self) -> IpAddr {
        Script::local_v4()
    }

    fn peer(&self) -> IpAddr {
        Script::peer_v4()
    }

    fn segment_within(&mut self, within: Duration) -> Option<(IpAddr, IpAddr, Segment)> {
        let peer = self.peer();
        self.wait(within, |target| {
            while let Some((_, sent)) = target.script.next_sent() {
                if let Some(found) = segment_of(&sent.bytes).filter(|(_, dst, _)| *dst == peer) {
                    return Some(found);
                }
            }
            None
        })
    }

    fn listen(&mut self, port: u16) -> usize {
        let options = ListenOptions { connection: StackTarget::options(), ..ListenOptions::default() };
        self.listeners.push(self.script.stack.tcp_listen(Local::Port(port), options).expect("the port is free"));
        self.listeners.len() - 1
    }

    fn accept(&mut self, listener: usize, within: Duration) -> Option<usize> {
        let stream = self.wait(within, |target| target.listeners[listener].try_accept().ok().map(|incoming| now(incoming.accept())))?;
        Some(self.keep(stream.expect("the connection is open")))
    }

    fn connect(&mut self, local_port: u16, peer: SocketAddr) -> usize {
        let local = SocketAddr::new(self.local(), local_port);
        let stream = self.script.stack.tcp_connect(Some(local), peer, StackTarget::options()).into_stream().expect("a connection can be opened");
        self.script.collect();
        self.keep(stream)
    }

    fn opened(&mut self, connection: usize, within: Duration) -> Option<Result<(), Failure>> {
        let outcome = self.wait(within, |target| poll_once(poll_fn(|cx| target.stream(connection).poll_established(cx))));
        outcome.map(|outcome| outcome.map_err(Failure::from))
    }

    fn write(&mut self, connection: usize, data: &[u8]) -> Result<usize, Failure> {
        let mut bytes = Bytes::copy_from_slice(data);
        let taken = match self.stream(connection).try_send(&mut bytes) {
            Ok(taken) => taken,
            Err(Error::WouldBlock) => 0,
            Err(error) => return Err(error.into()),
        };
        self.script.collect();
        Ok(taken)
    }

    fn read(&mut self, connection: usize, within: Duration) -> Read {
        let read = self.wait(within, |target| {
            let mut data = Vec::new();
            loop {
                match target.stream(connection).try_recv() {
                    Ok(Some(piece)) => data.extend_from_slice(&piece),
                    Ok(None) if data.is_empty() => return Some(Read::End),
                    Err(Error::WouldBlock) if data.is_empty() => return None,
                    Err(error) if data.is_empty() => return Some(Read::Failed(error.into())),
                    _ => return Some(Read::Data(data)),
                }
            }
        });
        self.script.collect();
        read.unwrap_or(Read::Nothing)
    }

    fn shutdown(&mut self, connection: usize) {
        self.stream(connection).try_shutdown().expect("the sending direction can be closed");
        self.script.collect();
    }

    fn abort(&mut self, connection: usize) {
        self.stream(connection).abort();
        self.connections[connection] = None;
        self.script.collect();
    }

    fn close(&mut self, connection: usize) {
        drop(self.connections[connection].take().expect("the connection has not been closed"));
        self.script.collect();
    }
}
