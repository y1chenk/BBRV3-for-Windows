//! Where what arrives for a socket waits for the application: a queue with a limit of memory,
//! and the one who waits for it.

use std::collections::VecDeque;
use std::sync::PoisonError;
use std::task::Waker;

use crate::buffer::Memory;
use crate::sync::{Mutex, MutexGuard};

struct Queue<T> {
    /// Each item with the memory that is counted for it.
    items: VecDeque<(T, usize)>,
    memory: usize,
    waker: Option<Waker>,
    closed: bool,
}

/// The receive queue of a socket.
pub(crate) struct Inbox<T> {
    queue: Mutex<Queue<T>>,
    /// How much memory the items that wait may hold.
    limit: usize,
}

impl<T> Inbox<T> {
    /// A queue for items of up to `limit` bytes of memory in all.
    pub fn new(limit: usize) -> Inbox<T> {
        Inbox {
            queue: Mutex::new(Queue {
                items: VecDeque::new(),
                memory: 0,
                waker: None,
                closed: false,
            }),
            limit,
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue<T>> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds an item that `charge` bytes are counted for, and puts whoever waits for it into
    /// `wakers`. Returns whether there was room: a queue that is empty takes whatever comes.
    pub fn push(&self, memory: &Memory, item: T, charge: usize, wakers: &mut Vec<Waker>) -> bool {
        let mut queue = self.queue();
        if queue.closed || (queue.memory + charge > self.limit && !queue.items.is_empty()) {
            return false;
        }
        queue.memory += charge;
        memory.charge(charge as u64);
        queue.items.push_back((item, charge));
        wakers.extend(queue.waker.take());
        true
    }

    fn park(queue: &mut Queue<T>, waker: Option<&Waker>) {
        if let Some(waker) = waker {
            match &mut queue.waker {
                Some(waiting) if waiting.will_wake(waker) => {}
                slot => *slot = Some(waker.clone()),
            }
        }
    }

    /// The item that has waited longest; if none waits, `waker` is woken when one arrives.
    pub fn pop(&self, memory: &Memory, waker: Option<&Waker>) -> Option<T> {
        let mut queue = self.queue();
        match queue.items.pop_front() {
            Some((item, charge)) => {
                queue.memory -= charge;
                memory.release(charge as u64);
                Some(item)
            }
            None => {
                Inbox::park(&mut queue, waker);
                None
            }
        }
    }

    /// Moves up to `most` of the items that wait into `out` and returns how many that were;
    /// if none waits, `waker` is woken when one arrives.
    pub fn pop_many(
        &self,
        memory: &Memory,
        most: usize,
        out: &mut Vec<T>,
        waker: Option<&Waker>,
    ) -> usize {
        let mut queue = self.queue();
        let count = queue.items.len().min(most);
        let mut released = 0;
        for (item, charge) in queue.items.drain(..count) {
            released += charge;
            out.push(item);
        }
        queue.memory -= released;
        memory.release(released as u64);
        if count == 0 {
            Inbox::park(&mut queue, waker);
        }
        count
    }

    /// Puts whoever waits for an item into `wakers`: something else has happened that they
    /// are to see.
    pub fn rouse(&self, wakers: &mut Vec<Waker>) {
        wakers.extend(self.queue().waker.take());
    }

    /// Closes the queue: what waits is let go, nothing more is taken, and whoever waits is
    /// woken.
    pub fn close(&self, memory: &Memory) {
        let mut queue = self.queue();
        queue.closed = true;
        queue.items.clear();
        memory.release(queue.memory as u64);
        queue.memory = 0;
        if let Some(waker) = queue.waker.take() {
            waker.wake();
        }
    }

    /// How many items wait.
    pub fn len(&self) -> usize {
        self.queue().items.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_queue_takes_what_fits_and_wakes_who_waits() {
        let memory = Memory::new(1 << 20);
        let inbox: Inbox<u32> = Inbox::new(100);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        assert_eq!(inbox.pop(&memory, Some(&waker)), None);
        let mut wakers = Vec::new();
        // The first item is taken whatever its size; the next ones while there is room.
        assert!(inbox.push(&memory, 1, 150, &mut wakers));
        assert_eq!(wakers.len(), 1, "whoever waited is to be woken");
        assert!(!inbox.push(&memory, 2, 10, &mut wakers));
        assert_eq!((inbox.len(), memory.used()), (1, 150));
        assert_eq!(inbox.pop(&memory, None), Some(1));
        assert!(inbox.push(&memory, 2, 60, &mut wakers));
        assert!(inbox.push(&memory, 3, 40, &mut wakers));
        assert!(!inbox.push(&memory, 4, 1, &mut wakers));
        let mut out = Vec::new();
        assert_eq!(inbox.pop_many(&memory, 1, &mut out, None), 1);
        assert_eq!(inbox.pop_many(&memory, 8, &mut out, None), 1);
        assert_eq!((out, memory.used()), (vec![2, 3], 0));
        // Nothing waits: the one who asks is woken when the queue is closed.
        assert_eq!(inbox.pop_many(&memory, 8, &mut Vec::new(), Some(&waker)), 0);
        assert!(inbox.push(&memory, 5, 10, &mut Vec::new()));
        inbox.close(&memory);
        assert_eq!((inbox.len(), memory.used()), (0, 0));
        assert!(!inbox.push(&memory, 6, 1, &mut wakers));
        assert_eq!(
            count.0.load(Ordering::Relaxed),
            0,
            "the wakers that were handed out are the caller's to wake"
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn an_item_is_counted_for_all_of_its_memory() {
        let memory = Memory::new(u64::MAX);
        let inbox: Inbox<u32> = Inbox::new(1 << 20);
        // An item in memory of more than four gigabytes, as a device may hand one over.
        let huge = (u32::MAX as usize) + 4097;
        assert!(inbox.push(&memory, 1, huge, &mut Vec::new()));
        assert_eq!(memory.used(), huge as u64);
        assert_eq!(inbox.pop(&memory, None), Some(1));
        assert_eq!(memory.used(), 0);
        assert!(
            inbox.push(&memory, 2, 10, &mut Vec::new()),
            "the queue is empty again"
        );
    }
}
