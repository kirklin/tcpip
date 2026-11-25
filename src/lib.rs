//! TCP and ICMP over IPv4 and IPv6 in user space: IP packets on one side, connections on the
//! other.

#![forbid(unsafe_code)]

pub mod address;
pub mod buffer;
pub mod error;
pub mod ip;
pub mod port;
pub mod random;
pub mod socket;
pub mod stack;
pub mod stats;
mod sync;
pub mod tcp;
pub mod time;
pub mod wire;

pub use address::Prefix;
pub use error::{Error, Result};
pub use port::{Data, Port, Received, Transmit};
pub use socket::tcp::{Connect, Incoming, TcpListener, TcpStream};
pub use stack::{Builder, Clock, Connection, Interface, InterfaceBuilder, Offload, Route, Stack};
pub use stats::{DropReason, IcmpCounts, IpCounts, Stats, TcpCounts, Traffic};
pub use tcp::{ListenOptions, Local, TcpOptions};
pub use time::Instant;
