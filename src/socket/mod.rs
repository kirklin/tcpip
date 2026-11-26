//! What applications hold: listeners, streams and sockets.

pub mod icmp;
pub(crate) mod inbox;
#[cfg(feature = "tokio")]
pub mod io;
pub mod tcp;
pub mod udp;
