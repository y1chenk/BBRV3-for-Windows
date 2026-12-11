//! A timer wheel in levels: the finest level has a slot for every nanosecond of the next 64,
//! each level above has slots 64 times as long. Putting a timer in takes a few operations
//! however many timers there are; a timer far away moves down a level each time the wheel
//! reaches the slot it waits in.
//!
//! Timers are never taken out. Whoever puts one in checks, when it fires, whether it still
//! means something.

/// How many bits of a moment choose the slot within a level.
const BITS: u32 = 6;
/// How many slots a level has.
const SLOTS: usize = 1 << BITS;
/// How many levels there are: together they span 2^60 nanoseconds, more than 36 years.
const LEVELS: usize = 10;
/// The farthest a timer can lie ahead; one that lies farther fires this far ahead.
const SPAN: u64 = (1 << (BITS * LEVELS as u32)) - 1;

struct Level<T> {
    slots: [Vec<(u64, T)>; SLOTS],
    /// A bit for every slot that holds something.
    occupied: u64,
}

/// A timer wheel over nanoseconds.
pub(crate) struct Wheel<T> {
    /// The moment the wheel has been advanced to. Every timer in the levels lies after it.
    now: u64,
    levels: [Level<T>; LEVELS],
    /// Timers that were due when they were put in.
    due: Vec<T>,
    len: usize,
}

impl<T> Wheel<T> {
    /// An empty wheel at the moment `now`.
    pub fn new(now: u64) -> Wheel<T> {
        let levels = std::array::from_fn(|_| Level {
            slots: std::array::from_fn(|_| Vec::new()),
            occupied: 0,
        });
        Wheel {
            now,
            levels,
            due: Vec::new(),
            len: 0,
        }
    }

    /// How many timers wait.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.len
    }

    /// The moment the wheel has been advanced to.
    #[cfg(test)]
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Puts in a timer that fires once the wheel is advanced to `deadline`.
    pub fn insert(&mut self, deadline: u64, item: T) {
        self.len += 1;
        if deadline <= self.now {
            self.due.push(item);
        } else {
            self.place(deadline.min(self.now.saturating_add(SPAN)), item);
        }
    }

    /// Puts a timer that lies after `now` into the slot it waits in.
    fn place(&mut self, deadline: u64, item: T) {
        // The highest bit in which the deadline differs from now says how far away it is, and
        // so which level it waits at.
        // A deadline that differs from now above the top level waits at the top level, in a
        // slot that the wheel reaches after it has gone round.
        let level = (((63 - ((self.now ^ deadline) | (SLOTS as u64 - 1)).leading_zeros()) / BITS)
            as usize)
            .min(LEVELS - 1);
        let slot = (deadline >> (BITS * level as u32)) as usize & (SLOTS - 1);
        self.levels[level].slots[slot].push((deadline, item));
        self.levels[level].occupied |= 1 << slot;
    }

    /// The next slot that holds something: its level, its index and the moment it starts at.
    fn next_slot(&self) -> Option<(usize, usize, u64)> {
        for (index, level) in self.levels.iter().enumerate() {
            if level.occupied == 0 {
                continue;
            }
            let shift = BITS * index as u32;
            let current = (self.now >> shift) as usize & (SLOTS - 1);
            // The slots in the order the wheel reaches them, the one after the current first.
            // Below the top level everything lies in a slot after the current one of the same
            // round; at the top level a slot at or before the current one is reached in the
            // next round.
            let ahead = level.occupied.rotate_right(current as u32 + 1);
            let slot = (current + 1 + ahead.trailing_zeros() as usize) % SLOTS;
            let round = (self.now >> shift >> BITS) + u64::from(slot <= current);
            let start = (round << BITS | slot as u64) << shift;
            return Some((index, slot, start));
        }
        None
    }

    /// The earliest moment at which advancing the wheel does something: the moment of the
    /// earliest timer, or the start of the longer slot it still waits in, which comes before.
    pub fn next(&self) -> Option<u64> {
        if !self.due.is_empty() {
            return Some(self.now);
        }
        self.next_slot().map(|(_, _, start)| start)
    }

    /// Advances the wheel to `to` and appends every timer that is due by then to `fired`, in
    /// the order of their deadlines.
    pub fn advance(&mut self, to: u64, fired: &mut Vec<T>) {
        self.len -= self.due.len();
        fired.append(&mut self.due);
        while let Some((level, slot, start)) = self.next_slot() {
            if start > to {
                break;
            }
            self.now = start;
            let timers = std::mem::take(&mut self.levels[level].slots[slot]);
            self.levels[level].occupied &= !(1 << slot);
            for (deadline, item) in timers {
                if deadline <= start {
                    self.len -= 1;
                    fired.push(item);
                } else {
                    self.place(deadline, item);
                }
            }
        }
        self.now = self.now.max(to);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn timers_fire_when_their_moment_comes() {
        let mut wheel = Wheel::new(1000);
        wheel.insert(1005, 'a');
        wheel.insert(1001, 'b');
        wheel.insert(1300, 'c');
        wheel.insert(900, 'd');
        wheel.insert(1000 + 5 * 3_600_000, 'e');
        assert_eq!(
            (wheel.len(), wheel.next()),
            (5, Some(1000)),
            "one was due when it came"
        );
        let mut fired = Vec::new();
        wheel.advance(1000, &mut fired);
        assert_eq!((fired.clone(), wheel.next()), (vec!['d'], Some(1001)));
        wheel.advance(1004, &mut fired);
        assert_eq!((fired.clone(), wheel.next()), (vec!['d', 'b'], Some(1005)));
        wheel.advance(1299, &mut fired);
        assert_eq!(fired, ['d', 'b', 'a']);
        // The timer at 1300 waits a level up, in a slot that starts before it.
        let next = wheel.next().unwrap();
        assert!(1299 < next && next <= 1300);
        wheel.advance(1300, &mut fired);
        assert_eq!((fired.clone(), wheel.len()), (vec!['d', 'b', 'a', 'c'], 1));
        wheel.advance(1000 + 5 * 3_600_000 - 1, &mut fired);
        assert_eq!(fired.len(), 4);
        wheel.advance(1000 + 5 * 3_600_000, &mut fired);
        assert_eq!(
            (fired.last(), wheel.len(), wheel.next()),
            (Some(&'e'), 0, None)
        );
    }

    #[test]
    fn a_timer_beyond_the_span_fires_at_the_span() {
        let mut wheel = Wheel::new(0);
        wheel.insert(u64::MAX, ());
        let mut fired = Vec::new();
        wheel.advance(SPAN - 1, &mut fired);
        assert!(fired.is_empty());
        wheel.advance(SPAN, &mut fired);
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn the_wheel_goes_round_at_its_top_level() {
        // Just before the moment whose bits above the top level change.
        let edge = 1u64 << (BITS * LEVELS as u32);
        let mut wheel = Wheel::new(edge - 10);
        wheel.insert(edge + 5, 'a');
        wheel.insert(edge - 3, 'b');
        wheel.insert(edge + (edge >> 1), 'c');
        wheel.insert(2 * edge - 20, 'd');
        let mut fired = Vec::new();
        wheel.advance(edge - 3, &mut fired);
        assert_eq!(fired, ['b']);
        wheel.advance(edge + 4, &mut fired);
        assert_eq!(fired, ['b']);
        wheel.advance(edge + 5, &mut fired);
        assert_eq!(fired, ['b', 'a']);
        wheel.advance(edge + (edge >> 1) - 1, &mut fired);
        assert_eq!(fired, ['b', 'a']);
        wheel.advance(2 * edge - 21, &mut fired);
        assert_eq!(fired, ['b', 'a', 'c']);
        wheel.advance(2 * edge - 20, &mut fired);
        assert_eq!((fired, wheel.len()), (vec!['b', 'a', 'c', 'd'], 0));
    }

    #[test]
    fn timers_of_one_moment_fire_in_the_order_they_came() {
        let mut wheel = Wheel::new(0);
        for index in 0..10 {
            wheel.insert(5000, index);
        }
        let mut fired = Vec::new();
        wheel.advance(5000, &mut fired);
        assert_eq!(fired, (0..10).collect::<Vec<_>>());
    }

    proptest! {
        /// Whatever is put in and however time moves, a timer fires in the first advance that
        /// reaches its deadline and in no earlier one, and the wheel never points at a moment
        /// later than its earliest timer. Stopping at every moment the wheel points at fires
        /// every timer at its own moment.
        #[test]
        fn the_wheel_agrees_with_a_plain_list(
            start in prop_oneof![0u64..1_000_000, ((1u64 << 36) - 300_000)..((1u64 << 36) + 1_000)],
            steps in prop::collection::vec((prop::collection::vec(0u64..400_000, 0..6), prop_oneof![0u64..5, 0u64..200, 0u64..100_000]), 1..40),
        ) {
            let mut wheel = Wheel::new(start);
            let mut waiting: Vec<(u64, usize)> = Vec::new();
            let mut now = start;
            let mut next_id = 0;
            for (deadlines, step) in steps {
                for ahead in deadlines {
                    // Some of them lie in the past.
                    let deadline = (now + ahead).saturating_sub(3);
                    wheel.insert(deadline, next_id);
                    waiting.push((deadline, next_id));
                    next_id += 1;
                }
                prop_assert_eq!(wheel.len(), waiting.len());
                let earliest = waiting.iter().map(|(deadline, _)| *deadline).min();
                match (wheel.next(), earliest) {
                    (None, None) => {}
                    (Some(next), Some(earliest)) => {
                        prop_assert!(next <= earliest.max(now), "the wheel points at {} and a timer is due at {}", next, earliest);
                        prop_assert!(next >= now);
                    }
                    other => prop_assert!(false, "{:?}", other),
                }
                now += step;
                let mut fired = Vec::new();
                // Every other round stops wherever the wheel points on the way.
                if next_id % 2 == 0 {
                    while let Some(stop) = wheel.next().filter(|stop| *stop <= now) {
                        let before = fired.len();
                        wheel.advance(stop, &mut fired);
                        for id in &fired[before..] {
                            let deadline = waiting.iter().find(|(_, waiting)| waiting == id).unwrap().0;
                            prop_assert!(deadline <= stop && (deadline == stop || deadline <= now - step), "a timer for {} fired at {}", deadline, stop);
                        }
                    }
                }
                wheel.advance(now, &mut fired);
                let mut expected: Vec<(u64, usize)> = waiting.iter().copied().filter(|(deadline, _)| *deadline <= now).collect();
                waiting.retain(|(deadline, _)| *deadline > now);
                let mut sorted = fired.clone();
                sorted.sort_unstable();
                expected.sort_unstable_by_key(|(_, id)| *id);
                prop_assert_eq!(sorted, expected.iter().map(|(_, id)| *id).collect::<Vec<_>>());
                prop_assert_eq!(wheel.now(), now);
            }
        }
    }
}
