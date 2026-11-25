//! IP and ICMP over IPv4 and IPv6 in user space: IP packets come in from devices, and what the
//! stack answers goes back out to them.

#![forbid(unsafe_code)]

pub mod address;
pub mod buffer;
pub mod error;
pub mod ip;
pub mod port;
pub mod random;
pub mod stack;
pub mod stats;
mod sync;
pub mod time;
pub mod wire;

pub use address::Prefix;
pub use error::{Error, Result};
pub use port::{Data, Port, Received, Transmit};
pub use stack::{Builder, Interface, InterfaceBuilder, Offload, Route, Stack};
pub use stats::{DropReason, IcmpCounts, IpCounts, Stats, Traffic};
pub use time::Instant;
