//! The time the stack works with: handed in by its caller, never read from a clock.

use std::ops::{Add, AddAssign, Sub};
use std::time::Duration;

/// A point in time: the nanoseconds that have passed since the stack was built. The caller of
/// the stack decides what time it is, so a simulation moves time as it likes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(u64);

impl Instant {
    /// The moment the stack was built.
    pub const ZERO: Instant = Instant(0);
    /// Later than any moment a stack lives to see.
    pub const FAR: Instant = Instant(u64::MAX);

    /// The moment `nanos` nanoseconds after the stack was built.
    pub const fn from_nanos(nanos: u64) -> Instant {
        Instant(nanos)
    }

    /// The moment `micros` microseconds after the stack was built.
    pub const fn from_micros(micros: u64) -> Instant {
        Instant(micros.saturating_mul(1_000))
    }

    /// The moment `millis` milliseconds after the stack was built.
    pub const fn from_millis(millis: u64) -> Instant {
        Instant(millis.saturating_mul(1_000_000))
    }

    /// The moment `secs` seconds after the stack was built.
    pub const fn from_secs(secs: u64) -> Instant {
        Instant(secs.saturating_mul(1_000_000_000))
    }

    /// Nanoseconds since the stack was built.
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// Whole microseconds since the stack was built.
    pub const fn as_micros(self) -> u64 {
        self.0 / 1_000
    }

    /// Whole milliseconds since the stack was built.
    pub const fn as_millis(self) -> u64 {
        self.0 / 1_000_000
    }

    /// How long after `earlier` this is; zero when it is not after it.
    pub const fn since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    /// This moment moved back by `duration`, not before the stack was built.
    pub fn before(self, duration: Duration) -> Instant {
        Instant(self.0.saturating_sub(nanos(duration)))
    }
}

/// A duration as nanoseconds, the longest one for anything longer than `u64` holds.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        Instant(self.0.saturating_add(nanos(duration)))
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, duration: Duration) {
        *self = *self + duration;
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;

    fn sub(self, earlier: Instant) -> Duration {
        self.since(earlier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_adds_up_and_never_wraps() {
        let start = Instant::from_millis(5);
        assert_eq!(start.as_nanos(), 5_000_000);
        assert_eq!(
            start + Duration::from_micros(3),
            Instant::from_micros(5_003)
        );
        assert_eq!(Instant::from_secs(2) - start, Duration::from_millis(1_995));
        assert_eq!(start - Instant::from_secs(2), Duration::ZERO);
        assert_eq!(start.before(Duration::from_secs(1)), Instant::ZERO);
        assert_eq!(Instant::FAR + Duration::from_secs(1), Instant::FAR);
        assert_eq!(Instant::ZERO + Duration::MAX, Instant::FAR);
        assert!(Instant::from_millis(1) < Instant::from_millis(2));
    }
}
