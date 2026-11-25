//! Tools for testing tcpip without a network: packets built and read field by field, and
//! scripts that drive a stack packet by packet on a clock of their own.

#![forbid(unsafe_code)]

pub mod packet;
pub mod script;

pub use script::Script;
