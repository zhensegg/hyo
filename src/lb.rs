use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use hyper::http::uri::Authority;

use crate::config::{HealthCheck, Protocol, Strategy};

static START: OnceLock<Instant> = OnceLock::new();

/// Milliseconds since process start.
pub fn now_ms() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub struct Host {
    pub addr: SocketAddr,
    pub authority: Authority,
    healthy: AtomicBool,
    failing_since: AtomicU64,
    pub errors: AtomicU64,
    /// Consecutive 5xx responses (circuit breaker counter).
    consec_5xx: AtomicU64,
    breaker_threshold: u32,
    cooldown_ms: u64,
}

impl Host {
    pub fn new(
        addr: &str,
        cooldown_ms: u64,
        breaker_threshold: u32,
    ) -> Result<Self, String> {
        let sock: SocketAddr = match addr.parse::<SocketAddr>() {
            Ok(s) => s,
            Err(_) => {
                use std::net::ToSocketAddrs;
                use std::thread::sleep;
                use std::time::Duration;
                // DNS may not be ready at container start; retry briefly.
                let mut resolved = None;
                for _ in 0..20 {
                    match addr.to_socket_addrs() {
                        Ok(mut it) => {
                            if let Some(sa) = it.next() {
                                resolved = Some(sa);
                                break;
                            }
                        }
                        Err(_) => sleep(Duration::from_millis(250)),
                    }
                }
                resolved.ok_or_else(|| format!("host {addr:?} did not resolve"))?
            }
        };
        let authority =
            Authority::try_from(addr.to_string()).map_err(|e| format!("host {addr:?}: {e}"))?;
        Ok(Self {
            addr: sock,
            authority,
            healthy: AtomicBool::new(true),
            failing_since: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            consec_5xx: AtomicU64::new(0),
            breaker_threshold,
            cooldown_ms,
        })
    }

    /// Active health check result.
    pub fn set_healthy(&self, v: bool) {
        self.healthy.store(v, Ordering::Relaxed);
    }

    /// Passive: a request failed on this host.
    pub fn mark_failure(&self) {
        self.failing_since.store(now_ms(), Ordering::Relaxed);
    }

    /// Passive: a request succeeded on this host.
    pub fn mark_success(&self) {
        self.failing_since.store(0, Ordering::Relaxed);
        self.healthy.store(true, Ordering::Relaxed);
        self.consec_5xx.store(0, Ordering::Relaxed);
    }

    /// Circuit breaker: consecutive 5xx reached threshold -> eject into cooldown.
    pub fn note_status(&self, status: u16) {
        if status >= 500 {
            let n = self.consec_5xx.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= self.breaker_threshold as u64 {
                self.failing_since.store(now_ms(), Ordering::Relaxed);
            }
        } else if status < 500 {
            self.consec_5xx.store(0, Ordering::Relaxed);
        }
    }

    pub fn is_up(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn is_healthy(&self) -> bool {
        if !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        let fs = self.failing_since.load(Ordering::Relaxed);
        if fs == 0 {
            return true;
        }
        now_ms().saturating_sub(fs) > self.cooldown_ms
    }
}

pub struct Upstream {
    pub name: String,
    pub idx: usize,
    pub strategy: Strategy,
    pub protocol: Protocol,
    pub health_check: Option<HealthCheck>,
    pub hosts: Vec<Arc<Host>>,
    /// Extra attempts on connect/pool errors (idempotent bodyless requests only).
    pub retries: u32,
    /// TLS connector when upstream tls = true.
    pub tls: Option<Arc<tokio_rustls::TlsConnector>>,
    /// Mirror of the config flags for non-tokio runtimes (uring).
    pub tls_enabled: bool,
    pub ca_cert_path: Option<String>,
}

const PICK_CAP: usize = 64;

/// Per-worker LB state: uncontended cursors and RNG (thread-local by construction).
pub struct LbLocal {
    rr: Vec<AtomicUsize>,
    rng: AtomicU64,
}

impl LbLocal {
    pub fn new(n_upstreams: usize) -> Self {
        Self {
            rr: (0..n_upstreams).map(|_| AtomicUsize::new(0)).collect(),
            rng: AtomicU64::new(0x9E37_79B9_7F4A_7C15 ^ std::process::id() as u64),
        }
    }

    fn next_rand(&self) -> usize {
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng.store(x, Ordering::Relaxed);
        (x >> 16) as usize
    }

    /// Pick an index among healthy hosts. Zero allocations.
    pub fn pick(&self, up: &Upstream, actives: &[AtomicUsize]) -> Option<usize> {
        let n = up.hosts.len();
        if n == 0 {
            return None;
        }
        match up.strategy {
            Strategy::RoundRobin => {
                let start = self.rr[up.idx].fetch_add(1, Ordering::Relaxed);
                for i in 0..n {
                    let idx = (start + i) % n;
                    if up.hosts[idx].is_healthy() {
                        return Some(idx);
                    }
                }
                None
            }
            Strategy::LeastConn => {
                let mut buf = [0usize; PICK_CAP];
                let mut count = 0usize;
                for (i, h) in up.hosts.iter().enumerate() {
                    if h.is_healthy() {
                        if count < PICK_CAP {
                            buf[count] = i;
                        }
                        count += 1;
                    }
                }
                if count == 0 {
                    return None;
                }
                if count > PICK_CAP {
                    // Too many hosts for sampling: plain least-loaded scan.
                    let mut best = usize::MAX;
                    let mut best_i = 0usize;
                    for (i, _) in up.hosts.iter().enumerate() {
                        if !up.hosts[i].is_healthy() {
                            continue;
                        }
                        let a = actives[i].load(Ordering::Relaxed);
                        if a < best {
                            best = a;
                            best_i = i;
                        }
                    }
                    return Some(best_i);
                }
                let i1 = buf[self.next_rand() % count];
                let i2 = buf[self.next_rand() % count];
                if i1 == i2 {
                    return Some(i1);
                }
                let a1 = actives[i1].load(Ordering::Relaxed);
                let a2 = actives[i2].load(Ordering::Relaxed);
                Some(if a1 <= a2 { i1 } else { i2 })
            }
        }
    }
}
