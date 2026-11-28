//! The load a kernel puts on the servers of `serve`, through its own sockets.
//!
//! ```text
//!   load up <address> <seconds> <connections>      writes to the sink, prints Gbit/s in total
//!   load down <address> <seconds> <connections>    reads from the source, prints Gbit/s in total
//!   load connect <address> <seconds> <at once>     opens and closes connections to the sink,
//!                                                  prints how many a second
//!   load echo <address> <count> <size>             a request of <size> bytes and its answer,
//!                                                  one after the other; prints the median and
//!                                                  the 99th percentile in microseconds
//!   load hold <address> <connections>              opens connections to the sink, prints `held`
//!                                                  and keeps them until it is killed
//!   load udp <address> <seconds> <size>            four senders of datagrams of <size> bytes to
//!                                                  the sink for datagrams, as fast as they go;
//!                                                  prints how many a second the sink received
//! ```

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const SINK: u16 = 5300;
const SOURCE: u16 = 5301;
const ECHO: u16 = 5302;
const DATAGRAMS: u16 = 5303;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let address: IpAddr = args[1].parse().expect("an address");
    let number = |index: usize| args[index].parse::<usize>().expect("a number");
    let seconds = |index: usize| Duration::from_secs_f64(args[index].parse().expect("seconds"));
    match args[0].as_str() {
        "up" => println!("{:.3}", transfer(SocketAddr::new(address, SINK), seconds(2), number(3), true).await),
        "down" => println!("{:.3}", transfer(SocketAddr::new(address, SOURCE), seconds(2), number(3), false).await),
        "connect" => println!("{:.0}", connect(SocketAddr::new(address, SINK), seconds(2), number(3)).await),
        "echo" => {
            let mut times = echo(SocketAddr::new(address, ECHO), number(2), number(3)).await;
            times.sort_unstable();
            let at = |fraction: f64| times[((times.len() as f64 * fraction) as usize).min(times.len() - 1)].as_secs_f64() * 1e6;
            println!("{:.1} {:.1}", at(0.5), at(0.99));
        }
        "hold" => hold(SocketAddr::new(address, SINK), number(2)).await,
        "udp" => println!("{:.0}", datagrams(SocketAddr::new(address, DATAGRAMS), seconds(2), number(3)).await),
        other => panic!("unknown command {other}"),
    }
}

/// Opens `connections` connections, moves bytes over all of them for `duration`, and returns
/// the Gbit/s they moved together, counted from the moment the last one was open.
async fn transfer(to: SocketAddr, duration: Duration, connections: usize, up: bool) -> f64 {
    let moved = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    // Every connection is open before the first byte moves: none has to get its SYN through
    // while the others fill the link.
    let streams = open(to, connections).await;
    let mut tasks = Vec::new();
    for mut stream in streams {
        let (moved, stop) = (moved.clone(), stop.clone());
        tasks.push(tokio::spawn(async move {
            let mut buffer = vec![0x5au8; if connections > 100 { 16 << 10 } else { 256 << 10 }];
            if !up {
                // The source starts to write when it is asked to.
                stream.write_all(&[1]).await.expect("asking for data");
            }
            while !stop.load(Ordering::Relaxed) {
                let count = if up { stream.write(&buffer).await } else { stream.read(&mut buffer).await }.expect("the connection lasts");
                assert!(count > 0, "the connection ended");
                moved.fetch_add(count as u64, Ordering::Relaxed);
            }
        }));
    }
    // The first second is left out: the connections are still finding their rates.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (start, before) = (Instant::now(), moved.load(Ordering::Relaxed));
    tokio::time::sleep(duration).await;
    let bytes = moved.load(Ordering::Relaxed) - before;
    let elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    for task in tasks {
        task.abort();
    }
    bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e9
}

/// Opens `count` connections, a few hundred at a time.
async fn open(to: SocketAddr, count: usize) -> Vec<TcpStream> {
    let mut streams = Vec::with_capacity(count);
    let mut opening = tokio::task::JoinSet::new();
    let mut started = 0;
    while streams.len() < count {
        while started < count && opening.len() < 256 {
            opening.spawn(TcpStream::connect(to));
            started += 1;
        }
        let stream = opening.join_next().await.expect("a connection that is being opened").expect("a task that connects").expect("connecting");
        // These connections end when this program does, in the middle of what they carry. A
        // socket that lingers for no time at all is reset then: the kernel keeps nothing of
        // it. Ten thousand connections left to close by themselves would go on sending what
        // they had queued, and the memory they hold makes the kernel keep the buffers of
        // every new connection small: whatever is measured next would be measured wrong.
        socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).expect("a socket that does not linger");
        streams.push(stream);
    }
    streams
}

/// `at_once` tasks each open a connection, close it, wait for the other end to close, and
/// start over. Returns the connections a second all of them completed.
async fn connect(to: SocketAddr, duration: Duration, at_once: usize) -> f64 {
    let done = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..at_once {
        let (done, stop) = (done.clone(), stop.clone());
        tasks.push(tokio::spawn(async move {
            let mut end = [0u8; 1];
            while !stop.load(Ordering::Relaxed) {
                let mut stream = TcpStream::connect(to).await.expect("connecting");
                stream.shutdown().await.expect("closing");
                assert_eq!(stream.read(&mut end).await.expect("the other end closes"), 0);
                done.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    tokio::time::sleep(duration).await;
    stop.store(true, Ordering::Relaxed);
    let count = done.load(Ordering::Relaxed);
    let elapsed = start.elapsed();
    for task in tasks {
        task.await.expect("a task that connects");
    }
    count as f64 / elapsed.as_secs_f64()
}

/// The time between writing a request and having read all of its answer, `count` times.
async fn echo(to: SocketAddr, count: usize, size: usize) -> Vec<Duration> {
    let mut stream = TcpStream::connect(to).await.expect("connecting");
    stream.set_nodelay(true).expect("no delay");
    let request = vec![0x33u8; size];
    let mut answer = vec![0u8; size];
    let mut times = Vec::with_capacity(count);
    for _ in 0..count {
        let sent = Instant::now();
        stream.write_all(&request).await.expect("writing");
        stream.read_exact(&mut answer).await.expect("reading");
        times.push(sent.elapsed());
    }
    times
}

/// How many datagrams the sink says it has received so far. The question is asked again
/// until an answer comes: under load either may be lost.
async fn received(socket: &UdpSocket) -> u64 {
    let mut answer = [0u8; 8];
    loop {
        socket.send(&[0u8; 4]).await.expect("asking the sink");
        if let Ok(Ok(8)) = tokio::time::timeout(Duration::from_millis(50), socket.recv(&mut answer)).await {
            return u64::from_be_bytes(answer);
        }
    }
}

/// Four tasks send datagrams of `size` bytes to the sink as fast as the kernel takes them.
/// Returns how many a second the sink received, the first second left out.
async fn datagrams(to: SocketAddr, duration: Duration, size: usize) -> f64 {
    let stop = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            let socket = UdpSocket::bind(SocketAddr::new(if to.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap(), 0)).await.expect("a socket");
            socket.connect(to).await.expect("the sink is on a route");
            let payload = vec![0x44u8; size];
            while !stop.load(Ordering::Relaxed) {
                // An interface whose queue is full turns datagrams away: that is the limit
                // being measured.
                let _ = socket.send(&payload).await;
            }
        }));
    }
    let asking = UdpSocket::bind(SocketAddr::new(if to.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap(), 0)).await.expect("a socket");
    asking.connect(to).await.expect("the sink is on a route");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = received(&asking).await;
    let start = Instant::now();
    tokio::time::sleep(duration).await;
    let after = received(&asking).await;
    let elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    for task in tasks {
        task.await.expect("a task that sends");
    }
    (after - before) as f64 / elapsed.as_secs_f64()
}

async fn hold(to: SocketAddr, connections: usize) {
    let _held = open(to, connections).await;
    println!("held");
    std::future::pending::<()>().await;
}
