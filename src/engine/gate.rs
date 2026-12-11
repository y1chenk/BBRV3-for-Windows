/// Timestamps from `WinDivert` and `QueryPerformanceCounter` share a clock.
/// Compare in ticks before converting to display units at the 50 ms boundary.
#[must_use]
pub fn handshake_rtt(
    sent: i64,
    received: i64,
    frequency: i64,
    threshold_ms: u32,
) -> Option<(bool, u64)> {
    let ticks = u128::try_from(received.checked_sub(sent)?).ok()?;
    let frequency = u128::try_from(frequency).ok().filter(|n| *n != 0)?;
    let admit = ticks * 1000 > frequency * u128::from(threshold_ms);
    Some((
        admit,
        u64::try_from(ticks * 1_000_000 / frequency).unwrap_or(u64::MAX),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equality_bypasses_and_one_tick_above_qualifies() {
        assert_eq!(
            handshake_rtt(10, 500_010, 10_000_000, 50),
            Some((false, 50000))
        );
        assert_eq!(
            handshake_rtt(10, 500_011, 10_000_000, 50),
            Some((true, 50000))
        );
        assert_eq!(handshake_rtt(10, 9, 10_000_000, 50), None);
        assert_eq!(handshake_rtt(10, 11, 0, 50), None);
    }
}
