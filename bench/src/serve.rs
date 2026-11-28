//! Servers on the stack, reached by the kernel over an xtun interface.
//!
//! ```text
//!   serve [--offload on|off] [--queues N] [--writers N]
//! ```
//!
//! `--writers` says how many tasks write to each queue of the interface at the same time: as
//! many as the machine has processors for each queue, unless it says otherwise.
//!
//! The interface `bench0` has 10.80.0.1/24 and fd80::1/64 for the kernel; the stack has
//! 10.80.0.2 and fd80::2. On the stack:
//!
//!   5300  a sink: reads what comes and counts it
//!   5301  a source: once the client has sent a byte, writes for as long as the connection
//!         lasts
//!   5302  an echo: what comes goes back
//!   5303  a sink for datagrams (UDP): counts what comes, and answers a datagram of four zero
//!         bytes with the count
//!
//! Prints `ready` once it listens, and on SIGTERM what the stack counted.

use std::hash::{BuildHasher, RandomState};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use tcpip::{Clock, Interface, ListenOptions, Local, Route, Stack, TcpListener, TcpStream, UdpOptions, UdpSocket};
use xtun::Tun;

const SINK: u16 = 5300;
const SOURCE: u16 = 5301;
const ECHO: u16 = 5302;
const DATAGRAMS: u16 = 5303;
/// How much memory the datagrams that wait for the sink may hold.
const DATAGRAM_BUFFER: usize = 4 << 20;

struct Options {
    offload: bool,
    queues: usize,
    /// How many tasks write to each queue; as many as there are processors for it if `None`.
    writers: Option<usize>,
}

fn options() -> Options {
    let mut options = Options { offload: cfg!(target_os = "linux"), queues: 1, writers: None };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().expect("a value");
        match flag.as_str() {
            "--offload" => options.offload = value == "on",
            "--queues" => options.queues = value.parse().expect("a number"),
            "--writers" => options.writers = Some(value.parse().expect("a number")),
            other => panic!("unknown flag {other}"),
        }
    }
    options
}

/// A seed that nobody else knows, for a stack that faces a network: drawn from the keys that
/// the standard library takes from the system for its hash tables.
fn seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (index, part) in seed.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *part = RandomState::new().hash_one(index).to_le_bytes();
    }
    seed
}

/// Accepts connections for as long as the listener lives and gives each to a task of `serve`.
fn accept<F>(listener: TcpListener, serve: fn(TcpStream, Arc<AtomicU64>) -> F, counted: Arc<AtomicU64>)
where
    F: Future<Output = tcpip::Result<()>> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let incoming = listener.accept().await.expect("the listener stays open");
            let counted = counted.clone();
            tokio::spawn(async move {
                if let Ok(stream) = incoming.accept().await {
                    let _ = serve(stream, counted).await;
                }
            });
        }
    });
}

async fn sink(stream: TcpStream, counted: Arc<AtomicU64>) -> tcpip::Result<()> {
    while let Some(bytes) = stream.recv().await? {
        counted.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    }
    stream.shutdown().await
}

async fn source(stream: TcpStream, counted: Arc<AtomicU64>) -> tcpip::Result<()> {
    let block = Bytes::from(vec![0x5au8; 256 << 10]);
    // The client says when to start: with many clients, all are connected first.
    if stream.recv().await?.is_none() {
        return stream.shutdown().await;
    }
    loop {
        stream.send(block.clone()).await?;
        counted.fetch_add(block.len() as u64, Ordering::Relaxed);
    }
}

async fn echo(stream: TcpStream, counted: Arc<AtomicU64>) -> tcpip::Result<()> {
    stream.set_nodelay(true)?;
    while let Some(bytes) = stream.recv().await? {
        counted.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        stream.send(bytes).await?;
    }
    stream.shutdown().await
}

/// Counts the datagrams that arrive. One of four zero bytes asks for the count, which goes
/// back to its sender as eight bytes.
async fn datagrams(socket: UdpSocket, counted: Arc<AtomicU64>) -> tcpip::Result<()> {
    let mut batch = Vec::new();
    loop {
        batch.clear();
        socket.recv_many(&mut batch, 64).await?;
        for datagram in &batch {
            if datagram.payload[..] == [0, 0, 0, 0] {
                let count = counted.load(Ordering::Relaxed);
                socket.send(&[datagram.reply(Bytes::copy_from_slice(&count.to_be_bytes()))]).await?;
            } else {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(unix)]
async fn terminated() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("a handler for SIGTERM");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(not(unix))]
async fn terminated() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let options = options();
    let builder = Tun::builder()
        .mtu(1500)
        .address("10.80.0.1/24".parse().unwrap())
        .address("fd80::1/64".parse().unwrap())
        .offload(options.offload);
    #[cfg(target_os = "linux")]
    let builder = builder.name("bench0").queues(options.queues);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(options.queues, 1, "only Linux gives an interface several queues");
    let (device, queues) = builder.build()?;
    let clock = Clock::real();
    let stack = Stack::builder(seed()).clock(clock.clone()).build(clock.now());
    let interface = stack
        .add_interface(Interface::ip().mtu(device.mtu()? as usize).ports(queues.len()).offload(tcpip::xtun::offload(&device)))
        .map_err(io::Error::from)?;
    for address in ["10.80.0.2/24", "fd80::2/64"] {
        interface.add_address(address.parse().unwrap()).map_err(io::Error::from)?;
    }
    for everything in ["0.0.0.0/0", "::/0"] {
        stack.add_route(everything.parse().unwrap(), Route::through(&interface)).map_err(io::Error::from)?;
    }
    // One task reads each queue, runs the timers and writes; the others only write, each with
    // a writer of its own, so that the queue is written to from several threads at once.
    let processors = std::thread::available_parallelism()?.get();
    let writers = options.writers.unwrap_or((processors / queues.len()).max(1));
    assert!(writers >= 1, "a queue has at least the writer of the task that drives it");
    let mut drivers = tokio::task::JoinSet::new();
    for (index, queue) in queues.into_iter().enumerate() {
        let (reader, writer) = queue.split()?;
        for _ in 1..writers {
            drivers.spawn(tcpip::output(interface.port(index), writer.try_clone()?));
        }
        drivers.spawn(tcpip::drive(interface.port(index), reader, writer));
    }
    let counters: [Arc<AtomicU64>; 4] = Default::default();
    let listen = |port: u16| stack.tcp_listen(Local::Port(port), ListenOptions::default()).map_err(io::Error::from);
    accept(listen(SINK)?, sink, counters[0].clone());
    accept(listen(SOURCE)?, source, counters[1].clone());
    accept(listen(ECHO)?, echo, counters[2].clone());
    // As many receive ends as the interface has queues, and a task at each: the datagrams of
    // one sender always reach the same end.
    let ends = options.queues;
    let socket = stack.udp_bind(Local::Port(DATAGRAMS), UdpOptions { receive_buffer: DATAGRAM_BUFFER, receivers: ends, ..UdpOptions::default() }).map_err(io::Error::from)?;
    for end in 0..ends {
        tokio::spawn(datagrams(socket.receiver(end), counters[3].clone()));
    }
    println!("ready");
    tokio::select! {
        _ = terminated() => {}
        stopped = drivers.join_next() => eprintln!("a task that drives a queue stopped: {stopped:?}"),
    }
    let [sunk, sourced, echoed, datagrams] = counters.map(|counter| counter.load(Ordering::Relaxed));
    println!("sink {sunk} source {sourced} echo {echoed} bytes, {datagrams} datagrams");
    println!("connections {} memory {} bytes", stack.connection_count(), stack.memory_used());
    let tcp = stack.stats().tcp();
    println!("segments {} received, {} sent, {} sent again, {} timeouts", tcp.segments_received, tcp.segments_sent, tcp.segments_sent_again, tcp.timeouts);
    println!("dropped {:?}", stack.stats().drops().collect::<Vec<_>>());
    Ok(())
}
