use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use concord_common::sync::lock;
use tokio::time::Instant;

use super::idle::QUIC_IDLE;

/// A failure seen again within this long is counted rather than logged, so one
/// client resending into a dropped flow logs once per flow a kept one would be.
pub(super) const FAILURE_QUIET: Duration = QUIC_IDLE;
pub(super) const FAILURE_KEYS: usize = 256;

#[derive(Default)]
pub(super) struct FailureLog {
    seen: Mutex<HashMap<(String, String), (Instant, u32)>>,
}

impl FailureLog {
    /// The failures held back since the last line for this pair when one is due now.
    pub(super) fn due(&self, source: String, remote: String, now: Instant) -> Option<u32> {
        let mut seen = lock(&self.seen);
        let key = (source, remote);
        if let Some((since, held)) = seen.get_mut(&key) {
            if now.duration_since(*since) < FAILURE_QUIET {
                *held = held.saturating_add(1);
                return None;
            }
            *since = now;
            return Some(std::mem::take(held));
        }
        if seen.len() >= FAILURE_KEYS {
            seen.retain(|_, (since, _)| now.duration_since(*since) < FAILURE_QUIET);
            if seen.len() >= FAILURE_KEYS {
                seen.clear();
            }
        }
        seen.insert(key, (now, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(log: &FailureLog, source: &str, now: Instant) -> Option<u32> {
        log.due(source.into(), "s.youtube.test:443".into(), now)
    }

    #[test]
    fn a_failure_resent_within_the_quiet_is_counted_not_logged() {
        let log = FailureLog::default();
        let start = Instant::now();

        assert_eq!(pair(&log, "172.19.0.1:50964", start), Some(0));
        for _ in 0..8 {
            assert_eq!(pair(&log, "172.19.0.1:50964", start), None);
        }
        assert_eq!(pair(&log, "172.19.0.1:49904", start), Some(0));
        assert_eq!(
            pair(&log, "172.19.0.1:50964", start + FAILURE_QUIET),
            Some(8)
        );
        assert_eq!(pair(&log, "172.19.0.1:50964", start + FAILURE_QUIET), None);
    }

    #[test]
    fn the_log_holds_at_most_its_keys() {
        let log = FailureLog::default();
        let start = Instant::now();
        for port in 0..FAILURE_KEYS * 2 {
            assert_eq!(pair(&log, &format!("172.19.0.1:{port}"), start), Some(0));
        }
        assert!(lock(&log.seen).len() <= FAILURE_KEYS);
    }
}
