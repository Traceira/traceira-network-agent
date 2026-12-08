use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    per_second: u32,
    granted: Mutex<VecDeque<Instant>>,
}

impl RateLimiter {
    pub fn new(per_second: u32) -> Self {
        Self {
            per_second: per_second.max(1),
            granted: Mutex::new(VecDeque::new()),
        }
    }

    #[cfg(test)]
    pub fn try_acquire(&self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    #[cfg(test)]
    pub fn try_acquire_at(&self, now: Instant) -> bool {
        self.reserve_at(now, Duration::ZERO).is_some()
    }

    /// Reserves the earliest instant at or after `now` that keeps at most
    /// `per_second` grants in any one-second window.
    /// Returns the wait, or `None` without reserving if the wait exceeds `max_wait`.
    pub fn reserve_at(&self, now: Instant, max_wait: Duration) -> Option<Duration> {
        let mut queue = self.granted.lock().unwrap_or_else(|e| e.into_inner());
        let window = Duration::from_secs(1);

        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }

        let cap = self.per_second as usize;
        let slot = if queue.len() < cap {
            now
        } else {
            now.max(queue[queue.len() - cap] + window)
        };
        let wait = slot - now;
        if wait > max_wait {
            return None;
        }

        queue.push_back(slot);
        Some(wait)
    }
}

#[allow(dead_code)]
fn assert_send_sync() {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<RateLimiter>();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Now,                      // the caller may start one unit of work now; it was recorded
    At(tokio::time::Instant), // too early: try again at this instant
    Never,                    // the next allowed instant cannot be represented
}

pub struct Pacer {
    last: Mutex<Option<tokio::time::Instant>>,
}

impl Pacer {
    pub fn new() -> Self {
        Self {
            last: Mutex::new(None),
        }
    }

    pub fn try_start(&self, now: tokio::time::Instant, per_second: f64) -> Start {
        let interval = Duration::from_nanos((1e9 / per_second).ceil() as u64);
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            None => {
                *last = Some(now);
                Start::Now
            }
            Some(prev) => match prev.checked_add(interval) {
                None => Start::Never,
                Some(next) => {
                    if now >= next {
                        *last = Some(now);
                        Start::Now
                    } else {
                        Start::At(next)
                    }
                }
            },
        }
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn ten_calls_at_t0_and_boundary_checks() {
        let limiter = RateLimiter::new(2);
        let t0 = Instant::now();

        let mut results = Vec::new();
        for _ in 0..10 {
            results.push(limiter.try_acquire_at(t0));
        }
        assert_eq!(
            results,
            vec![
                true, true, false, false, false, false, false, false, false, false
            ]
        );

        assert!(!limiter.try_acquire_at(t0 + Duration::from_millis(999)));
        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(1000)));
    }

    #[test]
    fn spread_calls_and_window_eviction() {
        let limiter = RateLimiter::new(4);
        let t0 = Instant::now();

        assert!(limiter.try_acquire_at(t0));
        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(100)));
        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(200)));
        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(300)));
        assert!(!limiter.try_acquire_at(t0 + Duration::from_millis(400)));

        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(1000)));
    }

    #[test]
    fn new_zero_behaves_like_new_one() {
        let limiter = RateLimiter::new(0);
        let t0 = Instant::now();

        assert!(limiter.try_acquire_at(t0));
        assert!(!limiter.try_acquire_at(t0));
        assert!(!limiter.try_acquire_at(t0 + Duration::from_millis(999)));
        assert!(limiter.try_acquire_at(t0 + Duration::from_millis(1000)));
    }

    #[test]
    fn concurrent_threads_acquire() {
        let limiter = Arc::new(RateLimiter::new(5));
        let mut handles = Vec::new();

        for _ in 0..8 {
            let lim = Arc::clone(&limiter);
            handles.push(thread::spawn(move || lim.try_acquire()));
        }

        let mut granted = 0;
        for handle in handles {
            if handle.join().expect("thread join") {
                granted += 1;
            }
        }

        assert_eq!(granted, 5);
    }

    #[test]
    fn reservations_wait_for_the_earliest_slot() {
        let limiter = RateLimiter::new(2);
        let t0 = Instant::now();
        let one_second = Duration::from_secs(1);
        let two_seconds = Duration::from_secs(2);

        for wait in [
            Duration::ZERO,
            Duration::ZERO,
            one_second,
            one_second,
            two_seconds,
        ] {
            assert_eq!(limiter.reserve_at(t0, two_seconds), Some(wait));
        }
    }

    #[test]
    fn reservation_beyond_max_wait_leaves_the_slot_available() {
        let limiter = RateLimiter::new(2);
        let t0 = Instant::now();
        let max_wait = Duration::from_secs(1);

        for wait in [Duration::ZERO, Duration::ZERO, max_wait, max_wait] {
            assert_eq!(limiter.reserve_at(t0, max_wait), Some(wait));
        }
        assert_eq!(limiter.reserve_at(t0, max_wait), None);

        assert_eq!(limiter.reserve_at(t0 + max_wait, max_wait), Some(max_wait));
        assert_eq!(limiter.reserve_at(t0 + max_wait, max_wait), Some(max_wait));
    }

    #[test]
    fn reserved_slots_are_ordered_and_respect_the_cap() {
        let limiter = RateLimiter::new(3);
        let t0 = Instant::now();
        let max_wait = Duration::from_secs(10);
        let window = Duration::from_secs(1);

        let slots: Vec<_> = (0..20)
            .map(|_| t0 + limiter.reserve_at(t0, max_wait).expect("available slot"))
            .collect();

        assert!(slots.windows(2).all(|pair| pair[0] <= pair[1]));
        for &slot in &slots {
            let count = slots
                .iter()
                .filter(|&&grant| grant <= slot && slot - grant < window)
                .count();
            assert!(count <= 3);
        }
    }

    #[test]
    fn reservation_is_immediate_after_the_window_passes() {
        let limiter = RateLimiter::new(1);
        let t0 = Instant::now();

        assert_eq!(limiter.reserve_at(t0, Duration::ZERO), Some(Duration::ZERO));
        assert_eq!(
            limiter.reserve_at(t0 + Duration::from_secs(1), Duration::ZERO),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn pacer_per_second_four() {
        let pacer = Pacer::new();
        let t0 = tokio::time::Instant::now();
        assert_eq!(pacer.try_start(t0, 4.0), Start::Now);
        assert_eq!(
            pacer.try_start(t0, 4.0),
            Start::At(t0 + Duration::from_millis(250))
        );
        assert_eq!(
            pacer.try_start(t0 + Duration::from_millis(249), 4.0),
            Start::At(t0 + Duration::from_millis(250))
        );
        assert_eq!(
            pacer.try_start(t0 + Duration::from_millis(250), 4.0),
            Start::Now
        );
        assert_eq!(
            pacer.try_start(t0 + Duration::from_millis(500), 4.0),
            Start::Now
        );
        assert_eq!(
            pacer.try_start(t0 + Duration::from_millis(600), 4.0),
            Start::At(t0 + Duration::from_millis(750))
        );
    }

    #[test]
    fn pacer_late_start() {
        let pacer = Pacer::new();
        let t0 = tokio::time::Instant::now();
        assert_eq!(pacer.try_start(t0, 4.0), Start::Now);
        assert_eq!(
            pacer.try_start(t0 + Duration::from_secs(2), 4.0),
            Start::Now
        );
        assert_eq!(
            pacer.try_start(
                t0 + Duration::from_secs(2) + Duration::from_millis(100),
                4.0
            ),
            Start::At(t0 + Duration::from_secs(2) + Duration::from_millis(250))
        );
    }

    #[test]
    fn pacer_per_second_three() {
        let pacer = Pacer::new();
        let t0 = tokio::time::Instant::now();
        let mut starts = Vec::new();
        let mut next_call = t0;

        while starts.len() < 10 {
            match pacer.try_start(next_call, 3.0) {
                Start::Now => {
                    starts.push(next_call);
                }
                Start::At(t) => {
                    next_call = t;
                }
                Start::Never => panic!("unexpected Start::Never"),
            }
        }

        assert_eq!(starts.len(), 10);
        for (i, &t_i) in starts.iter().enumerate() {
            let count = starts
                .iter()
                .filter(|&&t| t >= t_i && t < t_i + Duration::from_secs(1))
                .count();
            assert!(count <= 3, "start {i} had {count} starts within 1s");
        }
    }

    #[test]
    fn pacer_half_per_second() {
        let pacer = Pacer::new();
        let t0 = tokio::time::Instant::now();
        assert_eq!(pacer.try_start(t0, 0.5), Start::Now);
        assert_eq!(
            pacer.try_start(t0, 0.5),
            Start::At(t0 + Duration::from_secs(2))
        );
    }

    #[test]
    fn pacer_min_positive() {
        let pacer = Pacer::new();
        let t0 = tokio::time::Instant::now();
        assert_eq!(pacer.try_start(t0, f64::MIN_POSITIVE), Start::Now);
        match pacer.try_start(t0, f64::MIN_POSITIVE) {
            Start::Never => {}
            Start::At(t) => assert!(t >= t0 + Duration::from_secs(500 * 365 * 24 * 3600)),
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(
            pacer.try_start(t0, 1.0),
            Start::At(t0 + Duration::from_secs(1))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_concurrent() {
        use tokio::time::Instant;

        let pacer = Arc::new(Pacer::new());
        let instants = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let pacer = Arc::clone(&pacer);
            let instants = Arc::clone(&instants);
            handles.push(tokio::spawn(async move {
                let mut recorded = 0;
                while recorded < 4 {
                    match pacer.try_start(Instant::now(), 4.0) {
                        Start::Now => {
                            instants.lock().expect("lock instants").push(Instant::now());
                            recorded += 1;
                        }
                        Start::At(t) => {
                            tokio::time::sleep_until(t).await;
                        }
                        Start::Never => panic!("unexpected Start::Never"),
                    }
                }
            }));
        }

        for handle in handles {
            handle.await.expect("join task");
        }

        let mut v = instants.lock().expect("lock instants").clone();
        assert_eq!(v.len(), 8);
        v.sort();

        for i in 0..v.len() {
            let count = v
                .iter()
                .filter(|&&t| t >= v[i] && t < v[i] + Duration::from_secs(1))
                .count();
            assert!(count <= 4);
        }
        assert!(v[7] - v[0] >= Duration::from_millis(1750));
    }
}
