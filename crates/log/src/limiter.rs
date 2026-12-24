//! Keeps one source from filling the log and so pushing out everybody else's entries.

use crate::{Level, write};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MINUTE: Duration = Duration::from_secs(60);
/// Further sources share one count, so that many false addresses do not help.
const MOST_SOURCES: usize = 1000;

pub struct Limiter {
    per_minute: u32,
    seen: Mutex<(Option<Instant>, HashMap<String, u32>)>,
}

impl Limiter {
    pub fn new(per_minute: u32) -> Self {
        Self { per_minute, seen: Mutex::default() }
    }

    /// Whether another entry from this source should be written. What was left
    /// out is counted, and the count goes into the log when the minute is over.
    pub fn allows(&self, source: &str) -> bool {
        let (left_out, allowed) = self.count(source, Instant::now());
        for (source, entries) in left_out {
            write(Level::Warn, "left out", json!({ "source": source, "entries": entries }));
        }
        allowed
    }

    fn count(&self, source: &str, now: Instant) -> (Vec<(String, u32)>, bool) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let mut left_out = Vec::new();
        if seen.0.is_none_or(|since| now - since >= MINUTE) {
            left_out.extend(seen.1.drain().filter(|(_, n)| *n > self.per_minute));
            left_out.iter_mut().for_each(|(_, n)| *n -= self.per_minute);
            seen.0 = Some(now);
        }
        let known = seen.1.len() < MOST_SOURCES || seen.1.contains_key(source);
        let count = seen.1.entry(if known { source } else { "others" }.into()).or_default();
        *count = count.saturating_add(1);
        (left_out, *count <= self.per_minute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_does_not_use_up_the_others_share() {
        let (limiter, start) = (Limiter::new(2), Instant::now());
        let allowed: Vec<bool> = (0..4).map(|_| limiter.count("a", start).1).collect();
        assert_eq!(allowed, [true, true, false, false]);
        assert!(limiter.count("b", start).1);
        assert_eq!(limiter.count("a", start + MINUTE), (vec![("a".into(), 2)], true));
    }

    #[test]
    fn many_sources_share_one_count_in_the_end() {
        let (limiter, start) = (Limiter::new(1), Instant::now());
        let written = (0..5000).filter(|n| limiter.count(&n.to_string(), start).1).count();
        assert_eq!(written, MOST_SOURCES + 1);
    }
}
