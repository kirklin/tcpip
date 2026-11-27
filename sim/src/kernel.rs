//! The TCP of the system's kernel as the target of a script: a TUN interface with the
//! kernel on one address and the script's host on another. What the script injects is
//! written to the interface, what the kernel sends to the script's host is read from it,
//! and the sockets are sockets of the kernel. Needs the rights to create an interface.

use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use socket2::{Domain, Protocol, Socket, Type};
use xtun::{Packet, Reader, Tun, Writer};

use crate::packet::{Segment, segment_of, udp};
use crate::peer::Wire;
use crate::target::{Failure, PATIENCE, Read, Stray, Target};

/// How long a call that waits for the kernel sleeps between two looks.
const LOOK: Duration = Duration::from_millis(2);
/// How long a new interface may take before the kernel takes packets from it, and how long a
/// datagram is waited for before the next is sent.
const READY: Duration = Duration::from_secs(60);
const ASK_AGAIN: Duration = Duration::from_millis(250);

/// The number of the next interface: each target gets a subnet and a name of its own.
static NEXT: AtomicU8 = AtomicU8::new(1);

/// The kernel's TCP behind a TUN interface.
pub struct KernelTarget {
    local: IpAddr,
    peer: IpAddr,
    _device: xtun::Device,
    reader: Reader,
    writer: Writer,
    listeners: Vec<TcpListener>,
    connections: Vec<Slot>,
    began: Instant,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        match error.kind() {
            io::ErrorKind::ConnectionReset => Failure::Reset,
            io::ErrorKind::ConnectionRefused => Failure::Refused,
            io::ErrorKind::TimedOut => Failure::TimedOut,
            _ => Failure::Other,
        }
    }
}

impl Default for KernelTarget {
    fn default() -> KernelTarget {
        KernelTarget::new()
    }
}

impl KernelTarget {
    /// An interface of its own, with the kernel at `10.89.N.1` and the script's host at
    /// `10.89.N.2`.
    ///
    /// # Panics
    ///
    /// When the interface cannot be created: that takes the rights of root.
    pub fn new() -> KernelTarget {
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let local: IpAddr = format!("10.89.{number}.1").parse().unwrap();
        let peer: IpAddr = format!("10.89.{number}.2").parse().unwrap();
        // Whole packets with whole checksums: nothing is left to the device.
        // An MTU of 1500 whatever the system's default: Windows gives a Wintun adapter a far
        // larger one.
        let builder = Tun::builder().mtu(1500).address(format!("{local}/24").parse().unwrap()).offload(false);
        let builder = if cfg!(any(target_os = "linux", target_os = "android")) { builder.name(format!("tcpipk{number}")) } else { builder };
        // On Windows the interface is a Wintun adapter, with the `wintun.dll` the environment
        // points at.
        #[cfg(windows)]
        let builder = builder.wintun(std::env::var_os("XTUN_WINTUN").expect("XTUN_WINTUN names wintun.dll"));
        let (device, mut queues) = builder.build().expect("an interface: scripts against the kernel run as root");
        let (reader, writer) = queues.remove(0).split().expect("the two ends of the queue");
        let mut target = KernelTarget { local, peer, _device: device, reader, writer, listeners: Vec::new(), connections: Vec::new(), began: Instant::now() };
        // An address that was just added may not be usable for a moment.
        let deadline = Instant::now() + PATIENCE;
        while TcpListener::bind(SocketAddr::new(local, 0)).is_err() {
            assert!(Instant::now() < deadline, "the kernel does not let a socket bind to {local}");
            std::thread::sleep(LOOK);
        }
        target.wait_until_packets_arrive();
        target
    }

    /// Waits until a socket of the kernel receives a datagram of the script's host, and so the
    /// kernel takes packets from the interface. A system may drop what arrives on an interface
    /// for a while after it was made: Windows does on a new Wintun adapter for some seconds.
    fn wait_until_packets_arrive(&mut self) {
        let socket = UdpSocket::bind(SocketAddr::new(self.local, 0)).expect("a socket of the kernel");
        socket.set_read_timeout(Some(ASK_AGAIN)).expect("a socket that waits for a while");
        let to = socket.local_addr().expect("the socket's address");
        let deadline = Instant::now() + READY;
        let mut buffer = [0u8; 16];
        loop {
            assert!(Instant::now() < deadline, "the kernel takes nothing from the interface after {READY:?}");
            self.inject(&udp(SocketAddr::new(self.peer, 9), to, b"ready?"));
            match socket.recv(&mut buffer) {
                Ok(_) => return,
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(error) => panic!("the socket of the kernel failed: {error}"),
            }
        }
    }

    fn socket(&self, connection: usize) -> &Socket {
        match &self.connections[connection] {
            Slot::Open(socket) => socket,
            _ => panic!("connection {connection} is not open"),
        }
    }

    /// Makes an open socket the script's: it does not wait, and sends what is written.
    fn ready(socket: &Socket) {
        socket.set_nonblocking(true).expect("a socket that does not wait");
        socket.set_tcp_nodelay(true).expect("a socket that sends what is written");
    }

    fn keep(&mut self, socket: Socket) -> usize {
        KernelTarget::ready(&socket);
        self.connections.push(Slot::Open(socket));
        self.connections.len() - 1
    }

    /// Takes an open connection away from the script.
    fn take(&mut self, connection: usize) -> Socket {
        match std::mem::replace(&mut self.connections[connection], Slot::Gone) {
            Slot::Open(socket) => socket,
            _ => panic!("connection {connection} is not open"),
        }
    }
}

/// A connection of the kernel's application.
enum Slot {
    /// Being opened by a thread of its own, whose connect waits and gives the socket back with
    /// what came of it: the system's own word on whether the connection opened.
    Opening(Receiver<(Socket, io::Result<()>)>),
    Open(Socket),
    /// Closed, reset, or never opened.
    Gone,
}

impl Wire for KernelTarget {
    fn millis(&self) -> u32 {
        self.began.elapsed().as_millis() as u32
    }

    fn inject(&mut self, packet: &[u8]) {
        self.writer.set_timeout(Some(PATIENCE));
        self.writer.blocking_send(&[Packet::new(packet)]).expect("the interface takes the packet");
    }

    fn next_segment(&mut self) -> (IpAddr, IpAddr, Segment) {
        self.segment_within(PATIENCE).unwrap_or_else(|| panic!("the kernel sent no segment in {PATIENCE:?}"))
    }
}

impl Target for KernelTarget {
    fn local(&self) -> IpAddr {
        self.local
    }

    fn peer(&self) -> IpAddr {
        self.peer
    }

    /// A port of its own for each run of the scripts. A system that outlives a run, as Windows
    /// on a machine of its own does, keeps the connections that the run's scripts closed first
    /// in TIME-WAIT for minutes. A script of the next run that came from the same address and
    /// port would meet such a connection: Windows answers its SYN with nothing, and connects
    /// from the same port to it only once the connection is gone. The port follows the seconds
    /// of the wall clock when the first script of the run asks for it, so two runs less than
    /// 40,000 seconds apart have ports of their own.
    fn peer_port(&self) -> u16 {
        static PORT: OnceLock<u16> = OnceLock::new();
        *PORT.get_or_init(|| {
            let seconds = SystemTime::now().duration_since(UNIX_EPOCH).expect("a wall clock after 1970").as_secs();
            20_000 + (seconds % 40_000) as u16
        })
    }

    /// OpenBSD takes a reset only at the next expected sequence number, or at the one it last
    /// acknowledged or the one after, and drops any other without a word. illumos follows
    /// RFC 9293 without RFC 5961.
    fn stray_reset(&self) -> Stray {
        if cfg!(target_os = "openbsd") {
            Stray::Ignored
        } else if cfg!(target_os = "illumos") {
            Stray::Obeyed
        } else {
            Stray::Challenged
        }
    }

    /// illumos answers a SYN on an open connection with a reset and ends the connection.
    fn stray_syn(&self) -> Stray {
        if cfg!(target_os = "illumos") { Stray::Obeyed } else { Stray::Challenged }
    }

    fn segment_within(&mut self, within: Duration) -> Option<(IpAddr, IpAddr, Segment)> {
        let deadline = Instant::now() + within;
        let mut packet = vec![0u8; 65_536];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            self.reader.set_timeout(Some(left));
            let len = match self.reader.blocking_recv_packet(&mut packet) {
                Ok(len) => len,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => return None,
                Err(error) => panic!("reading from the interface failed: {error}"),
            };
            // The kernel says other things on an interface too; only its segments for the
            // script's host are the script's affair.
            if let Some(found) = segment_of(&packet[..len]).filter(|(src, dst, _)| *src == self.local && *dst == self.peer) {
                return Some(found);
            }
        }
    }

    fn listen(&mut self, port: u16) -> usize {
        let listener = TcpListener::bind(SocketAddr::new(self.local, port)).expect("the port is free");
        listener.set_nonblocking(true).expect("a listener that does not wait");
        self.listeners.push(listener);
        self.listeners.len() - 1
    }

    fn accept(&mut self, listener: usize, within: Duration) -> Option<usize> {
        let deadline = Instant::now() + within;
        loop {
            match self.listeners[listener].accept() {
                Ok((stream, _)) => return Some(self.keep(Socket::from(stream))),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("accepting failed: {error}"),
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(LOOK);
        }
    }

    fn connect(&mut self, local_port: u16, peer: SocketAddr) -> usize {
        let socket = Socket::new(Domain::for_address(peer), Type::STREAM, Some(Protocol::TCP)).expect("a socket");
        socket.set_reuse_address(true).expect("an address that may be used again");
        socket.bind(&SocketAddr::new(self.local, local_port).into()).expect("the port is free");
        let (done, waiting) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = socket.connect(&peer.into());
            let _ = done.send((socket, outcome));
        });
        self.connections.push(Slot::Opening(waiting));
        self.connections.len() - 1
    }

    fn opened(&mut self, connection: usize, within: Duration) -> Option<Result<(), Failure>> {
        let outcome = match &self.connections[connection] {
            Slot::Open(_) => return Some(Ok(())),
            Slot::Gone => panic!("connection {connection} is gone"),
            Slot::Opening(waiting) => match waiting.recv_timeout(within) {
                Ok(outcome) => outcome,
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => panic!("the thread that opens connection {connection} is gone"),
            },
        };
        match outcome {
            (socket, Ok(())) => {
                KernelTarget::ready(&socket);
                self.connections[connection] = Slot::Open(socket);
                Some(Ok(()))
            }
            (_, Err(error)) => {
                self.connections[connection] = Slot::Gone;
                Some(Err(error.into()))
            }
        }
    }

    fn write(&mut self, connection: usize, data: &[u8]) -> Result<usize, Failure> {
        let mut socket = self.socket(connection);
        match socket.write(data) {
            Ok(taken) => Ok(taken),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(error) => Err(error.into()),
        }
    }

    fn read(&mut self, connection: usize, within: Duration) -> Read {
        let deadline = Instant::now() + within;
        let mut data = vec![0u8; 65_536];
        loop {
            let mut socket = self.socket(connection);
            match socket.read(&mut data) {
                Ok(0) => return Read::End,
                Ok(len) => {
                    data.truncate(len);
                    return Read::Data(data);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Read::Failed(error.into()),
            }
            if Instant::now() >= deadline {
                return Read::Nothing;
            }
            std::thread::sleep(LOOK);
        }
    }

    fn shutdown(&mut self, connection: usize) {
        self.socket(connection).shutdown(Shutdown::Write).expect("the sending direction can be closed");
    }

    fn abort(&mut self, connection: usize) {
        // A socket that is closed while it may linger for no time at all is reset.
        let socket = self.take(connection);
        socket.set_linger(Some(Duration::ZERO)).expect("a socket that does not linger");
        drop(socket);
    }

    fn close(&mut self, connection: usize) {
        drop(self.take(connection));
    }
}
