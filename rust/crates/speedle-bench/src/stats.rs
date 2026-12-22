//! Latency statistics shared by the Rust runner. The algorithm is a line-by-line
//! port of `summarize`/`runPar` in `testdata/goref/main.go`, so Go and Rust
//! numbers are computed the same way.

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// One benchmark measurement. Field names match the Go reference output.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    pub ops: usize,
    pub threads: usize,
    pub secs: f64,
    pub ops_per_sec: f64,
    pub min_ns: i64,
    pub mean_ns: i64,
    pub p50_ns: i64,
    pub p95_ns: i64,
    pub p99_ns: i64,
    pub max_ns: i64,
}

/// Nearest-rank percentile over sorted samples (same rounding as Go).
fn pct(sorted: &[i64], p: f64) -> i64 {
    let n = sorted.len();
    let idx = ((n as f64) * p + 0.999999) as isize - 1;
    let idx = idx.clamp(0, n as isize - 1) as usize;
    sorted[idx]
}

/// Summarize per-operation latencies (ns) measured over `wall` time.
pub fn summarize(mut lat: Vec<i64>, threads: usize, wall: Duration) -> Stats {
    assert!(!lat.is_empty(), "no samples");
    lat.sort_unstable();
    let n = lat.len();
    let sum: i64 = lat.iter().sum();
    let secs = wall.as_secs_f64();
    Stats {
        ops: n,
        threads,
        secs,
        ops_per_sec: n as f64 / secs,
        min_ns: lat[0],
        mean_ns: sum / n as i64,
        p50_ns: pct(&lat, 0.50),
        p95_ns: pct(&lat, 0.95),
        p99_ns: pct(&lat, 0.99),
        max_ns: lat[n - 1],
    }
}

/// Run `op(i)` for `i in 0..iters`, striped over `threads` OS threads, timing
/// every call individually. Mirrors Go's `runPar` (goroutine per thread).
pub fn run_par<F>(iters: usize, threads: usize, op: F) -> Stats
where
    F: Fn(usize) + Sync,
{
    let threads = threads.max(1);
    let start = Instant::now();
    let lat = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let op = &op;
                s.spawn(move || {
                    let mut lat = Vec::with_capacity(iters / threads + 1);
                    let mut i = t;
                    while i < iters {
                        let s = Instant::now();
                        op(i);
                        lat.push(s.elapsed().as_nanos() as i64);
                        i += threads;
                    }
                    lat
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("benchmark thread panicked"))
            .collect::<Vec<_>>()
    });
    summarize(lat, threads, start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_use_nearest_rank() {
        let lat: Vec<i64> = (1..=100).collect();
        let s = summarize(lat, 1, Duration::from_secs(1));
        assert_eq!((s.min_ns, s.p50_ns, s.p95_ns, s.p99_ns, s.max_ns), (1, 50, 95, 99, 100));
        assert_eq!(s.mean_ns, 50);
        assert_eq!(s.ops, 100);
    }

    #[test]
    fn run_par_covers_every_index() {
        let hits: Vec<std::sync::atomic::AtomicUsize> =
            (0..97).map(|_| Default::default()).collect();
        let s = run_par(97, 4, |i| {
            hits[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        assert_eq!(s.ops, 97);
        assert_eq!(s.threads, 4);
        assert!(hits.iter().all(|h| h.load(std::sync::atomic::Ordering::Relaxed) == 1));
    }
}
