//! Tools for testing tcpip without a network: packets built and read field by field, and
//! scripts that drive a stack packet by packet on a clock of their own.

#![forbid(unsafe_code)]

#[cfg(feature = "kernel")]
pub mod kernel;
pub mod packet;
pub mod peer;
pub mod script;
pub mod target;
pub mod world;

pub use peer::{Peer, Wire, now, poll_once};
pub use script::Script;
pub use target::{StackTarget, Target};
pub use world::{Link, LinkStats, World};
