use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio_rustls::rustls::ServerConfig;

use crate::config::{Config, SniRoute};
use crate::lb::Upstream;
use crate::stats::Registry;
use crate::tlsfront::TlsFrontend;

fn path_matches(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

pub struct Router {
    routes: Vec<(String, Arc<Upstream>)>,
}

impl Router {
    pub fn build(cfg: &Config, upstreams: &[Arc<Upstream>]) -> Self {
        let mut routes: Vec<(String, Arc<Upstream>)> = cfg
            .routes
            .iter()
            .map(|r| {
                let u = upstreams
                    .iter()
                    .find(|u| u.name == r.upstream)
                    .expect("validated route upstream");
                (r.path.clone(), u.clone())
            })
            .collect();
        routes.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Self { routes }
    }

    /// Longest-prefix match, returns shared upstream without allocations.
    pub fn match_path<'a>(&'a self, path: &str) -> Option<&'a Arc<Upstream>> {
        self.routes
            .iter()
            .find(|(p, _)| path_matches(path, p))
            .map(|(_, u)| u)
    }
}

/// IPv4 CIDR allow-list for trusted proxies ("10.0.0.0/8", "172.17.0.5").
#[derive(Clone)]
pub struct TrustedProxies {
    rules: Vec<(u32, u32)>, // (mask, masked_network)
}

impl TrustedProxies {
    pub fn parse(list: &[String]) -> Result<Self, String> {
        let mut rules = Vec::new();
        for s in list {
            let (net_s, prefix): (&str, u8) = match s.split_once('/') {
                Some((n, p)) => (
                    n.trim(),
                    p.trim().parse::<u8>().map_err(|e| format!("{s}: {e}"))?,
                ),
                None => (s.trim(), 32),
            };
            let net = net_s
                .parse::<Ipv4Addr>()
                .map_err(|e| format!("{s}: {e}"))?;
            if prefix > 32 {
                return Err(format!("{s}: prefix > 32"));
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            rules.push((mask, u32::from(net) & mask));
        }
        Ok(Self { rules })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        let v4 = match ip {
            std::net::IpAddr::V4(v) => u32::from(v),
            std::net::IpAddr::V6(_) => return false,
        };
        self.rules.iter().any(|(mask, net)| v4 & mask == *net)
    }
}

pub struct Core {
    pub upstreams: Vec<Arc<Upstream>>,
    pub router: Router,
    pub request_timeout: Option<Duration>,
    pub http2_only: bool,
    pub admin_addr: String,
    pub admin_token: String,
    pub header_read_timeout: Duration,
    pub max_body_bytes: u64,
    pub max_conns: usize,
    pub access_log: bool,
    pub json_log: bool,
    pub request_id_enabled: bool,
    pub trusted_proxies: TrustedProxies,
    /// TLS server config when listener.tls is set (swapped on reload).
    pub tls: Option<Arc<TlsFrontend>>,
    /// SNI routing tables keyed by listener bind address.
    pub sni: std::collections::HashMap<String, (Vec<SniRoute>, Option<String>)>,
    pub tunnel: Option<crate::config::Tunnel>,
    pub started: Instant,
}

/// Atomically swappable runtime state for hot config reload.
pub struct Snapshot {
    pub core: Arc<Core>,
    pub registry: Arc<Registry>,
}

pub type SharedSnap = Arc<ArcSwap<Snapshot>>;

/// Build everything from a config file. `workers` fixed at process start
/// (thread count cannot change on reload).
pub fn build_snapshot(
    cfg: &Config,
    workers: usize,
    extra_shards: usize,
    tls_front: Option<Arc<TlsFrontend>>,
) -> Result<Snapshot, String> {
    let upstreams = build_upstreams(cfg)?;
    let topology: Vec<usize> = upstreams.iter().map(|u| u.hosts.len()).collect();
    let registry = Arc::new(Registry::new(workers + extra_shards, &topology));
    let core = build_core(cfg, upstreams, tls_front)?;
    Ok(Snapshot { core, registry })
}

fn build_client_connector(ca_path: Option<&str>) -> Result<tokio_rustls::TlsConnector, String> {
    let roots = match ca_path {
        None => {
            let mut roots = rustls::RootCertStore::empty();
            let loaded = rustls_native_certs::load_native_certs();
            for cert in &loaded.certs {
                let _ = roots.add(cert.clone());
            }
            roots
        }
        Some(path) => {
            let pem = std::fs::read(path).map_err(|e| format!("ca_cert {path}: {e}"))?;
            let mut rd = std::io::BufReader::new(pem.as_slice());
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_pemfile::certs(&mut rd) {
                let c = c.map_err(|e| format!("ca_cert {path}: {e}"))?;
                roots.add(c).map_err(|e| format!("ca_cert {path}: {e}"))?;
            }
            roots
        }
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )))
}

pub fn build_upstreams(cfg: &Config) -> Result<Vec<Arc<Upstream>>, String> {
    let base_tls = build_client_connector(None)?;

    cfg.upstreams
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let hosts = u
                .hosts
                .iter()
                .map(|a| crate::lb::Host::new(a, cfg.global.passive_cooldown_secs * 1000, u.breaker_5xx))
                .collect::<Result<Vec<_>, String>>()?
                .into_iter()
                .map(Arc::new)
                .collect();
            let tls = if u.tls {
                Some(Arc::new(build_client_connector(u.ca_cert.as_deref())?))
            } else {
                None
            };
            Ok(Arc::new(Upstream {
                name: u.name.clone(),
                idx: i,
                strategy: u.strategy,
                protocol: u.protocol,
                health_check: u.health_check.clone(),
                hosts,
                retries: u.retries,
                tls_enabled: u.tls,
                ca_cert_path: u.ca_cert.clone(),
                tls,
            }))
        })
        .collect()
}

fn server_tls_config(
    resolver: Arc<DynCertResolverAlias>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, String> {
    let mut sc = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    sc.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(sc))
}

type DynCertResolverAlias = crate::tlsfront::DynCertResolver;

/// Build the TLS frontend for a config: explicit ACME front wins, then static PEM.
fn resolve_frontend(cfg: &Config, tls_front: Option<Arc<TlsFrontend>>) -> Result<Option<Arc<TlsFrontend>>, String> {
    match tls_front {
        Some(f) => Ok(Some(f)),
        None => match &cfg.listeners.http.tls {
            Some(t) => Ok(Some(crate::tlsfront::static_frontend(&t.cert, &t.key)?)),
            None => Ok(None),
        },
    }
}

pub fn build_core(
    cfg: &Config,
    upstreams: Vec<Arc<Upstream>>,
    tls_front: Option<Arc<TlsFrontend>>,
) -> Result<Arc<Core>, String> {
    let router = Router::build(cfg, &upstreams);
    let g = &cfg.global;
    let tls = resolve_frontend(cfg, tls_front)?;

    let mut sni = std::collections::HashMap::new();
    for s in &cfg.listeners.sni {
        let routes: Vec<SniRoute> = s
            .routes
            .iter()
            .map(|r| SniRoute {
                name: r.name.to_ascii_lowercase(),
                target: r.target.clone(),
            })
            .collect();
        sni.insert(s.addr.clone(), (routes, s.default.clone()));
    }

    Ok(Arc::new(Core {
        upstreams,
        router,
        request_timeout: g.request_timeout_ms.map(Duration::from_millis),
        http2_only: cfg.listeners.http.http2_only,
        admin_addr: cfg.admin.addr.clone(),
        admin_token: cfg.admin.token.clone(),
        header_read_timeout: Duration::from_millis(g.header_read_timeout_ms.max(100)),
        max_body_bytes: g.max_body_bytes,
        max_conns: g.max_conns,
        access_log: g.access_log,
        json_log: g.log_format == "json",
        request_id_enabled: g.request_id,
        trusted_proxies: TrustedProxies::parse(&g.trusted_proxies)?,
        tls,
        sni,
        tunnel: cfg.tunnel.clone(),
        started: Instant::now(),
    }))
}
