//! The locks and atomics of the stack. They are those of the standard library; in a build
//! with `--cfg tcpip_shuttle` they are those of shuttle, which runs the threads of a test in
//! schedules of its choosing and stops at each of them.

#[cfg(tcpip_shuttle)]
pub(crate) use shuttle::sync::{Mutex, MutexGuard, RwLock};
#[cfg(not(tcpip_shuttle))]
pub(crate) use std::sync::{Mutex, MutexGuard, RwLock};

pub(crate) mod atomic {
    #[cfg(tcpip_shuttle)]
    pub(crate) use shuttle::sync::atomic::{
        AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize,
    };
    pub(crate) use std::sync::atomic::Ordering;
    #[cfg(not(tcpip_shuttle))]
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize};
}
