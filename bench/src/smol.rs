//! The servers of `serve` on smoltcp, for measuring both the same way.
//!
//! ```text
//!   smol [--sinks N] [--sources N]
//! ```
//!
//! The interface `bench0` has 10.80.0.1/24 for the kernel; smoltcp has 10.80.0.2. A socket of
//! smoltcp is one connection with buffers of a fixed size, and every poll looks at every
//! socket: the number of sockets is chosen for what is measured. There are `--sinks` sockets
//! on port 5300, `--sources` on 5301 and eight on 5302, which share 256 MiB of buffers among
//! them, at most 1 MiB each; a socket on port 5303 counts datagrams as the sink of `serve`
//! does. smoltcp neither takes nor hands over segments larger than the
//! MTU, so the interface carries packets of the MTU with whole checksums. One thread does
//! everything, as smoltcp is made for. Prints `ready` once it listens.

use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{CongestionControl, Socket, SocketBuffer};
use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use xtun::{Packet, Tun};

const SINK: u16 = 5300;
const SOURCE: u16 = 5301;
const ECHO: u16 = 5302;
const DATAGRAMS: u16 = 5303;
const ECHOES: usize = 8;
/// How much memory the datagrams that wait for the sink may hold, and how many of them.
const DATAGRAM_BUFFER: usize = 4 << 20;
const DATAGRAM_COUNT: usize = 32_768;
/// The memory all the buffers of one kind of socket may take together.
const BUFFERS: usize = 256 << 20;
/// How many frames are read before the stack has its turn.
const BATCH: usize = 4096;

/// The packets between the interface and smoltcp.
#[derive(Default)]
struct Queues {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct Rx(Vec<u8>);

struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Queues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1500;
        capabilities
    }
}

/// What a socket serves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Sink,
    /// A source, and whether its client has said to start.
    Source(bool),
    Echo,
}

fn options() -> (usize, usize) {
    let (mut sinks, mut sources) = (64, 8);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value: usize = args.next().expect("a value").parse().expect("a number");
        match flag.as_str() {
            "--sinks" => sinks = value,
            "--sources" => sources = value,
            other => panic!("unknown flag {other}"),
        }
    }
    (sinks, sources)
}

/// A socket with buffers of the two sizes, which sends what is written at once and slows down
/// as CUBIC says.
fn socket(rx: usize, tx: usize) -> Socket<'static> {
    let mut socket = Socket::new(SocketBuffer::new(vec![0u8; rx]), SocketBuffer::new(vec![0u8; tx]));
    socket.set_congestion_control(CongestionControl::Cubic);
    socket.set_nagle_enabled(false);
    socket
}

/// Lets one socket do what its server does. Returns whether it did anything.
fn serve(socket: &mut Socket<'_>, kind: &mut Kind, block: &[u8], scratch: &mut [u8]) -> bool {
    let mut worked = false;
    if !socket.is_open() {
        let port = match kind {
            Kind::Sink => SINK,
            Kind::Source(started) => {
                *started = false;
                SOURCE
            }
            Kind::Echo => ECHO,
        };
        socket.listen(port).expect("a closed socket listens");
        return true;
    }
    match kind {
        Kind::Sink => {
            while socket.can_recv() {
                match socket.recv(|data| (data.len(), data.len())) {
                    Ok(taken) if taken > 0 => worked = true,
                    _ => break,
                }
            }
        }
        Kind::Source(started) => {
            // The client says when to start: with many clients, all are connected first.
            if !*started && socket.can_recv() {
                let _ = socket.recv(|data| (data.len(), ()));
                *started = true;
                worked = true;
            }
            while *started && socket.can_send() {
                match socket.send_slice(block) {
                    Ok(taken) if taken > 0 => worked = true,
                    _ => break,
                }
            }
        }
        Kind::Echo => {
            while socket.can_recv() && socket.can_send() {
                let room = (socket.send_capacity() - socket.send_queue()).min(scratch.len());
                let Ok(taken) = socket.recv_slice(&mut scratch[..room]) else { break };
                if taken == 0 {
                    break;
                }
                socket.send_slice(&scratch[..taken]).expect("the room was there");
                worked = true;
            }
        }
    }
    // A peer that has closed its direction is followed.
    if socket.is_active() && !socket.may_recv() && socket.may_send() && !socket.can_recv() {
        socket.close();
        worked = true;
    }
    worked
}

fn main() -> io::Result<()> {
    let (sinks, sources) = options();
    let builder = Tun::builder().mtu(1500).address("10.80.0.1/24".parse().unwrap()).offload(false);
    #[cfg(target_os = "linux")]
    let builder = builder.name("bench0");
    let (_device, mut queues) = builder.build()?;
    let (mut reader, mut writer) = queues.remove(0).split()?;

    let started = std::time::Instant::now();
    let now = || Instant::from_micros(started.elapsed().as_micros() as i64);
    let mut phy = Queues::default();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut phy, now());
    iface.update_ip_addrs(|addresses| addresses.push(IpCidr::new(IpAddress::v4(10, 80, 0, 2), 24)).expect("room for an address"));

    let mut sockets = SocketSet::new(Vec::new());
    let mut served: Vec<(SocketHandle, Kind)> = Vec::new();
    let share = |count: usize| (BUFFERS / count).clamp(16 << 10, 1 << 20);
    for _ in 0..sinks {
        served.push((sockets.add(socket(share(sinks), 256)), Kind::Sink));
    }
    for _ in 0..sources {
        served.push((sockets.add(socket(256, share(sources).max(64 << 10))), Kind::Source(false)));
    }
    for _ in 0..ECHOES {
        served.push((sockets.add(socket(64 << 10, 64 << 10)), Kind::Echo));
    }
    let waiting = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; DATAGRAM_COUNT], vec![0u8; DATAGRAM_BUFFER]);
    let answers = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 1024]);
    let mut sink = udp::Socket::new(waiting, answers);
    sink.bind(DATAGRAMS).expect("the port is free");
    let datagrams = sockets.add(sink);
    let mut received = 0u64;
    let mut asking = Vec::new();
    let block = vec![0x5au8; 256 << 10];
    let mut scratch = vec![0u8; 64 << 10];
    let mut listening = false;
    loop {
        // Frames from the interface.
        let mut read = false;
        while phy.rx.len() < BATCH {
            match reader.try_recv() {
                Ok(mut batch) => {
                    for frame in batch.frames() {
                        phy.rx.push_back(frame.into_data().to_vec());
                    }
                    read = true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        // The stack, the servers, and the stack again for what the servers wrote.
        let at = now();
        iface.poll(at, &mut phy, &mut sockets);
        let mut worked = false;
        for (handle, kind) in &mut served {
            worked |= serve(sockets.get_mut::<Socket<'_>>(*handle), kind, &block, &mut scratch);
        }
        // The sink for datagrams: a datagram of four zero bytes asks for the count.
        let sink = sockets.get_mut::<udp::Socket<'_>>(datagrams);
        while let Ok((data, from)) = sink.recv() {
            if data == [0u8; 4] {
                asking.push(from.endpoint);
            } else {
                received += 1;
            }
            worked = true;
        }
        for endpoint in asking.drain(..) {
            let _ = sink.send_slice(&received.to_be_bytes(), endpoint);
        }
        if worked {
            iface.poll(at, &mut phy, &mut sockets);
        }
        if !listening {
            listening = true;
            println!("ready");
        }
        // Packets for the interface.
        if !phy.tx.is_empty() {
            let packets: Vec<Packet<'_>> = phy.tx.iter().map(|packet| Packet::new(packet)).collect();
            writer.blocking_send(&packets)?;
            drop(packets);
            phy.tx.clear();
        }
        // Nothing to do: until a frame arrives or a timer of the stack runs out.
        if !read && !worked && phy.rx.is_empty() {
            let delay = iface.poll_delay(at, &sockets).map_or(Duration::from_millis(100), |delay| Duration::from_micros(delay.total_micros()));
            if !delay.is_zero() {
                reader.set_timeout(Some(delay.min(Duration::from_millis(100))));
                match reader.blocking_readable() {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
}
