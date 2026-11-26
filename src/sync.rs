//! The locks and atomics of the stack, which every part of it takes from here.

pub(crate) use std::sync::{Mutex, MutexGuard, RwLock};

pub(crate) mod atomic {
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
}
