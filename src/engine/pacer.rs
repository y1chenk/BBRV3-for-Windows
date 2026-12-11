//! Deadline wait for the thread that owns the TCP timers and WAN egress.

use crossbeam_channel::{Receiver, RecvTimeoutError, TryRecvError};
use std::hint::spin_loop;
use std::time::{Duration, Instant};

pub enum Wake<T> {
    Input(T),
    Deadline,
    Closed,
}

/// One estimate per worker. A late wake raises the margin immediately.
/// On-time wakes decay it so that a transient stall does not waste a core.
pub struct AdaptiveWait {
    estimate: Duration,
}
impl Default for AdaptiveWait {
    fn default() -> Self {
        Self {
            estimate: Duration::from_micros(4),
        }
    }
}
impl AdaptiveWait {
    #[must_use]
    pub fn window(&self, ceiling: Duration) -> Duration {
        self.estimate.min(ceiling)
    }
    pub fn observe(&mut self, oversleep: Duration) {
        let sample = oversleep.min(Duration::from_micros(250));
        self.estimate = sample.max(self.estimate.saturating_sub(self.estimate / 8));
    }
    pub fn wait<T>(
        &mut self,
        input: &Receiver<T>,
        deadline: Option<Instant>,
        ceiling: Duration,
    ) -> Wake<T> {
        let Some(deadline) = deadline else {
            return input.recv().map_or(Wake::Closed, Wake::Input);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        let spin = self.window(ceiling);
        if remaining > spin {
            let wake_at = deadline.checked_sub(spin).unwrap_or(deadline);
            match input.recv_deadline(wake_at) {
                Ok(value) => return Wake::Input(value),
                Err(RecvTimeoutError::Disconnected) => return Wake::Closed,
                Err(RecvTimeoutError::Timeout) => {
                    self.observe(Instant::now().saturating_duration_since(wake_at));
                }
            }
        }
        loop {
            if Instant::now() >= deadline {
                return Wake::Deadline;
            }
            match input.try_recv() {
                Ok(value) => return Wake::Input(value),
                Err(TryRecvError::Disconnected) => return Wake::Closed,
                Err(TryRecvError::Empty) => spin_loop(),
            }
        }
    }
}

/// Sleep in the channel wait until the final spin window. An earlier input
/// can preempt both phases. Idle workers block with no periodic timer.
#[must_use]
pub fn wait_until<T>(input: &Receiver<T>, deadline: Option<Instant>, spin: Duration) -> Wake<T> {
    AdaptiveWait::default().wait(input, deadline, spin)
}

/// Per-flow send deadline. Charge after a successful departure. Idle time
/// earns no credit and a late wake cannot cause a burst of overdue segments.
#[derive(Default, Debug)]
pub struct DepartureClock {
    next: Option<Instant>,
}

impl DepartureClock {
    #[must_use]
    pub fn deadline(&self, now: Instant) -> Instant {
        self.next.unwrap_or(now).max(now)
    }
    pub fn sent(&mut self, now: Instant, bytes: usize, bytes_per_second: std::num::NonZeroU64) {
        let nanos = (bytes as u128 * 1_000_000_000).div_ceil(u128::from(bytes_per_second.get()));
        let interval = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        self.next = self.deadline(now).checked_add(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;
    #[test]
    fn gigabit_spacing_and_late_wakeup() {
        let now = Instant::now();
        let mut clock = DepartureClock::default();
        let rate = NonZeroU64::new(312_500_000).unwrap();
        clock.sent(now, 1500, rate);
        assert_eq!(clock.deadline(now) - now, Duration::from_nanos(4800));
        let late = now + Duration::from_millis(15);
        clock.sent(late, 1500, rate);
        assert_eq!(clock.deadline(late) - late, Duration::from_nanos(4800));
    }
    #[test]
    fn input_interrupts_a_far_deadline_and_disconnect_wakes_idle_worker() {
        let (tx, rx) = crossbeam_channel::bounded(1);
        tx.send(7).unwrap();
        assert!(matches!(
            wait_until(
                &rx,
                Some(Instant::now() + Duration::from_secs(10)),
                Duration::from_millis(2)
            ),
            Wake::Input(7)
        ));
        drop(tx);
        assert!(matches!(
            wait_until(&rx, None, Duration::ZERO),
            Wake::Closed
        ));
    }
}
