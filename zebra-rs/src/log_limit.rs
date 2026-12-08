//! A rate limit for the log lines of a task that reads or writes packets,
//! and the interface name such a line gives.

use std::time::{Duration, Instant};

/// Shortest time between two log lines of one kind from one reader or
/// writer task.
pub const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Rate limit for a log line that a neighbor, or a failure that persists,
/// can raise once per packet: one line per interval, carrying the number of
/// events that were not logged in between.
pub struct LogLimit {
    interval: Duration,
    last: Option<Instant>,
    held: u64,
}

impl LogLimit {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
            held: 0,
        }
    }

    /// `Some(n)` when the event should be logged now, `n` being the number
    /// of events held back since the last line; `None` to hold this one
    /// back too.
    pub fn pass(&mut self) -> Option<u64> {
        self.pass_at(Instant::now())
    }

    fn pass_at(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < self.interval)
        {
            self.held += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }
}

/// An interface's name for a log line, or its index when it has none
/// (the interface is gone).
pub fn ifname(ifindex: u32) -> String {
    nix::net::if_::if_indextoname(ifindex)
        .ok()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| format!("ifindex {ifindex}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_limit_passes_one_line_per_interval_and_counts_the_rest() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut limit = LogLimit::new(Duration::from_secs(10));

        assert_eq!(limit.pass_at(at(0)), Some(0));
        assert_eq!(limit.pass_at(at(1)), None);
        assert_eq!(limit.pass_at(at(9)), None);
        assert_eq!(limit.pass_at(at(10)), Some(2));
        assert_eq!(limit.pass_at(at(19)), None);
        assert_eq!(limit.pass_at(at(30)), Some(1));
        assert_eq!(limit.pass_at(at(40)), Some(0));
    }
}
