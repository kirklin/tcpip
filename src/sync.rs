//! The locks and atomics of the stack, which every part of it takes from here.

pub(crate) use std::sync::Mutex;

pub(crate) mod atomic {
    pub(crate) use std::sync::atomic::{AtomicU64, Ordering};
}
