use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Latency histogram: bucket b counts samples in (2^(b-1), 2^b] microseconds.
pub const LAT_BUCKETS: usize = 32;

#[inline]
pub fn lat_bucket(us: u64) -> usize {
    let b = 64 - us.max(1).leading_zeros();
    (b as usize).min(LAT_BUCKETS) - 1
}

fn bucket_upper(b: usize) -> u64 {
    if b == 0 {
        1
    } else {
        1u64 << b
    }
}

/// Per-worker stats shard. Each field is written by exactly one worker thread,
/// so atomics are uncontended; the admin thread only reads them.
pub struct Shard {
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    pub in_flight: AtomicI64,
    pub lat: [AtomicU64; LAT_BUCKETS],
    pub host_requests: Vec<Vec<AtomicU64>>,
    pub host_active: Vec<Vec<AtomicUsize>>,
}

impl Shard {
    pub fn new(topology: &[usize]) -> Self {
        Self {
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            in_flight: AtomicI64::new(0),
            lat: std::array::from_fn(|_| AtomicU64::new(0)),
            host_requests: topology
                .iter()
                .map(|n| (0..*n).map(|_| AtomicU64::new(0)).collect())
                .collect(),
            host_active: topology
                .iter()
                .map(|n| (0..*n).map(|_| AtomicUsize::new(0)).collect())
                .collect(),
        }
    }

    #[inline]
    pub fn record_latency(&self, us: u64) {
        self.lat[lat_bucket(us)].fetch_add(1, Ordering::Relaxed);
    }
}

pub struct Registry {
    pub shards: Vec<Arc<Shard>>,
}

impl Registry {
    pub fn new(workers: usize, topology: &[usize]) -> Self {
        Self {
            shards: (0..workers)
                .map(|_| Arc::new(Shard::new(topology)))
                .collect(),
        }
    }

    pub fn total_requests(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.requests.load(Ordering::Relaxed))
            .sum()
    }

    pub fn total_errors(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.errors.load(Ordering::Relaxed))
            .sum()
    }

    pub fn total_in_flight(&self) -> i64 {
        self.shards
            .iter()
            .map(|s| s.in_flight.load(Ordering::Relaxed))
            .sum()
    }

    pub fn merged_hist(&self) -> [u64; LAT_BUCKETS] {
        let mut out = [0u64; LAT_BUCKETS];
        for s in &self.shards {
            for (o, i) in out.iter_mut().zip(s.lat.iter()) {
                *o += i.load(Ordering::Relaxed);
            }
        }
        out
    }

    /// Approximate percentile in microseconds.
    pub fn latency_percentile(&self, p: f64) -> Option<u64> {
        let hist = self.merged_hist();
        let total: u64 = hist.iter().sum();
        if total == 0 {
            return None;
        }
        let target = ((total as f64) * p).ceil() as u64;
        let mut cum = 0u64;
        for (b, c) in hist.iter().enumerate() {
            cum += c;
            if cum >= target {
                return Some(bucket_upper(b));
            }
        }
        Some(bucket_upper(LAT_BUCKETS - 1))
    }

    pub fn avg_latency_us(&self) -> Option<u64> {
        let hist = self.merged_hist();
        let total: u64 = hist.iter().sum();
        if total == 0 {
            return None;
        }
        let weighted: u128 = hist
            .iter()
            .enumerate()
            .map(|(b, c)| (*c as u128) * (bucket_upper(b) / 2).max(1) as u128)
            .sum();
        Some((weighted / total as u128) as u64)
    }
}
