use std::error::Error;

use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub listeners: Listeners,
    pub admin: Admin,
    #[serde(default)]
    pub global: Global,
    /// ACME automatic TLS (Let's Encrypt / compatible). Overrides listeners.http.tls.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// Authenticated CONNECT tunnel ingress.
    #[serde(default)]
    pub tunnel: Option<Tunnel>,
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AcmeConfig {
    /// Contact address, e.g. "admin@example.com".
    pub email: String,
    /// DNS names to issue certificates for.
    pub domains: Vec<String>,
    /// Use Let's Encrypt staging endpoint.
    #[serde(default)]
    pub staging: bool,
    /// Persisted account + certificate storage.
    #[serde(default = "default_acme_dir")]
    pub storage_dir: String,
    /// Override directory URL (private CA / pebble).
    #[serde(default)]
    pub directory_url: Option<String>,
}

fn default_acme_dir() -> String {
    "data/acme".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct Listeners {
    pub http: Listener,
    /// L4 TLS passthrough routers (SNI-based).
    #[serde(default)]
    pub sni: Vec<SniListener>,
    /// Raw UDP session relays.
    #[serde(default)]
    pub udp: Vec<UdpListener>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SniListener {
    pub addr: String,
    /// Fallback target for non-matching/non-TLS traffic.
    #[serde(default)]
    pub default: Option<String>,
    pub routes: Vec<SniRoute>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SniRoute {
    /// SNI to match; "*.example.com" suffix wildcards supported.
    pub name: String,
    /// "host:port" passthrough target (resolved per connection).
    pub target: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct UdpListener {
    pub addr: String,
    /// "host:port" relay target.
    pub target: String,
    #[serde(default = "default_udp_timeout")]
    pub idle_timeout_secs: u64,
}

fn default_udp_timeout() -> u64 {
    60
}

/// Authenticated CONNECT tunnel ingress on HTTP listeners.
#[derive(Debug, Deserialize, Clone)]
pub struct TunnelConfig {
    pub enabled: bool,
    /// Bearer token required in Proxy-Authorization.
    pub token: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Listener {
    pub addr: String,
    /// Serve HTTP/2 only (prior knowledge, no TLS). Default: auto HTTP/1.1 (+ h2 via TLS/ALPN).
    #[serde(default)]
    pub http2_only: bool,
    /// Enable HTTP/3 on the same port (UDP). Requires tls or [acme].
    #[serde(default)]
    pub http3: bool,
    /// TLS termination. When set, ALPN negotiates h2/http1.1 automatically.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsConfig {
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Admin {
    pub addr: String,
    /// Bearer token for /stats,/upstreams,/metrics,/reload. Empty = open (dev only).
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Global {
    /// 0 = auto (number of CPUs). Thread-per-core: each worker has its own
    /// accept loop, LB state and connection pool.
    pub workers: usize,
    /// Max idle keep-alive connections kept per upstream host per worker.
    pub pool_max_idle: usize,
    pub pool_idle_timeout_secs: u64,
    /// Passive cooldown: host is skipped for this long after a failed request.
    pub passive_cooldown_secs: u64,
    /// None = no timeout. Accepts ms number or the string "null".
    #[serde(default, deserialize_with = "deserialize_opt_ms")]
    pub request_timeout_ms: Option<u64>,
    /// Slowloris protection: max time to receive full request head.
    pub header_read_timeout_ms: u64,
    /// Reject requests with Content-Length above this (chunked is capped while streaming).
    pub max_body_bytes: u64,
    /// Max concurrent downstream connections.
    pub max_conns: usize,
    /// Access log on/off.
    pub access_log: bool,
    /// "text" or "json".
    pub log_format: String,
    /// Generate and propagate x-request-id.
    pub request_id: bool,
    /// CIDRs (IPv4) whose XFF chains are trusted; others get their XFF overwritten.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

impl Default for Global {
    fn default() -> Self {
        Self {
            workers: 0,
            pool_max_idle: 512,
            pool_idle_timeout_secs: 90,
            passive_cooldown_secs: 5,
            request_timeout_ms: Some(30_000),
            header_read_timeout_ms: 10_000,
            max_body_bytes: 32 * 1024 * 1024,
            max_conns: 200_000,
            access_log: true,
            log_format: "text".into(),
            request_id: true,
            trusted_proxies: Vec::new(),
        }
    }
}

fn deserialize_opt_ms<'de, D>(d: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let v = Option::<toml::Value>::deserialize(d)?;
    match v {
        None => Ok(None),
        Some(toml::Value::Integer(i)) if i >= 0 => Ok(Some(i as u64)),
        Some(toml::Value::String(s)) if s == "null" => Ok(None),
        Some(other) => Err(serde::de::Error::custom(format!(
            "request_timeout_ms: expected ms or \"null\", got {other}"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    RoundRobin,
    LeastConn,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Http1,
    #[serde(alias = "h2")]
    Http2,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamConfig {
    pub name: String,
    pub hosts: Vec<String>,
    #[serde(default = "default_strategy")]
    pub strategy: Strategy,
    /// "http1" (default) or "h2" (prior-knowledge HTTP/2 multiplexing).
    #[serde(default)]
    pub protocol: Protocol,
    /// TLS to upstream (system root store; optional custom CA pem).
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub ca_cert: Option<String>,
    /// Extra attempts after the first one on connect/pool errors (idempotent, bodyless requests).
    #[serde(default)]
    pub retries: u32,
    /// Circuit breaker: eject host into cooldown after this many consecutive 5xx.
    #[serde(default = "default_breaker")]
    pub breaker_5xx: u32,
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
}

fn default_strategy() -> Strategy {
    Strategy::RoundRobin
}

fn default_breaker() -> u32 {
    5
}

#[derive(Debug, Clone, Deserialize)]
pub struct HealthCheck {
    pub path: String,
    pub interval_secs: u64,
    #[serde(default = "hc_default_timeout_ms")]
    pub timeout_ms: u64,
}

fn hc_default_timeout_ms() -> u64 {
    2_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteConfig {
    /// Prefix path, longest match wins ("/" matches everything).
    pub path: String,
    pub upstream: String,
}

/// CONNECT tunnel section.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct Tunnel {
    pub enabled: bool,
    pub token: String,
}

impl Config {
    pub fn load(path: &str) -> Result<Self, Box<dyn Error>> {
        let s = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&s)?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), Box<dyn Error>> {
        if self.listeners.http.http3 && self.listeners.http.tls.is_none() && self.acme.is_none() {
            return Err("http3 = true requires listeners.http.tls or [acme] (QUIC always uses TLS 1.3)".into());
        }
        if let Some(acme) = &self.acme {
            if acme.domains.is_empty() {
                return Err("[acme]: domains must not be empty".into());
            }
            if !acme.email.contains('@') {
                return Err(format!("[acme]: email {:?} looks invalid", acme.email).into());
            }
        }
        for s in &self.listeners.sni {
            if s.routes.is_empty() && s.default.is_none() {
                return Err(format!("sni listener {} has no routes and no default", s.addr).into());
            }
        }
        for r in &self.routes {
            if r.path.is_empty() || !r.path.starts_with('/') {
                return Err(format!("route path {:?} must start with '/'", r.path).into());
            }
            if !self.upstreams.iter().any(|u| u.name == r.upstream) {
                return Err(format!(
                    "route {:?} references unknown upstream {:?}",
                    r.path, r.upstream
                )
                .into());
            }
        }
        for u in &self.upstreams {
            if u.hosts.is_empty() {
                return Err(format!("upstream {:?} has no hosts", u.name).into());
            }
            if u.retries > 5 {
                return Err(format!("upstream {:?}: retries > 5 is excessive", u.name).into());
            }
            if let Some(h) = &u.health_check {
                if h.path.is_empty() || !h.path.starts_with('/') {
                    return Err(format!("upstream {:?}: health_check.path must start with '/'", u.name).into());
                }
            }
        }
        Ok(())
    }
}


