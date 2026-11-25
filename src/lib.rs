//! What an IP stack in user space is built on: headers read and written field by field, the
//! time the stack works with, and random numbers and keys that follow from a seed.

#![forbid(unsafe_code)]

pub mod random;
pub mod time;
pub mod wire;

pub use time::Instant;
