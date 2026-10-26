//! Wall-clock time as WRAP represents it: Unix milliseconds (`docs/PROTOCOL.md` 7.1 `ts`,
//! 7.5 rule 8). Timers belong to `tokio::time::Instant`; only timestamps come from here
//! (`ARCHITECTURE.md` section 3, "Time").

use std::time::{SystemTime, UNIX_EPOCH};

/// The current wall-clock time in Unix milliseconds (7.1 `ts`, 7.3 request-id time part).
///
/// Never panics: a clock before the Unix epoch yields `0` and a clock beyond `i64::MAX` ms
/// saturates.
pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_after_spec_examples() {
        // The spec's examples are dated 2026-10-25; the clock must at least be in this century.
        assert!(now_ms() > 1_700_000_000_000);
    }
}
