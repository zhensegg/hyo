use std::convert::Infallible;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::AUTHORIZATION;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::core::{Core, SharedSnap, Snapshot};
use crate::stats::{Registry, LAT_BUCKETS};
use crate::worker::{BoxError, DynBody, ACTIVE_CONNS};

/// Reloadable runtime shared between admin endpoint and SIGHUP handler.
#[derive(Clone)]
pub struct AdminCtx {
    pub snap: SharedSnap,
    pub config_path: String,
    pub workers: usize,
    pub tls_front: Option<Arc<crate::tlsfront::TlsFrontend>>,
    pub lock: Arc<Mutex<()>>,
}

impl AdminCtx {
    pub fn reload(&self) -> Result<(), String> {
        let _g = self.lock.lock().unwrap();
        let cfg = crate::config::Config::load(&self.config_path).map_err(|e| e.to_string())?;
        cfg.validate().map_err(|e| e.to_string())?;
        let fresh = crate::core::build_snapshot(&cfg, self.workers, 0, self.tls_front.clone())?;
        self.snap.store(Arc::new(fresh));
        tracing::info!(target: "hyo", "config reloaded from {}", self.config_path);
        Ok(())
    }
}

pub async fn run_admin(
    mut ctx: AdminCtx,
    std_listener: std::net::TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    let addr = ctx.snap.load().core.admin_addr.clone();
    let tcp = TcpListener::from_std(std_listener)?;
    eprintln!("[hyo] admin listening on http://{addr} (GET /stats /healthz /upstreams /metrics, POST /reload)");
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => break,
            s = tcp.accept() => match s {
                Ok((s, _)) => s,
                Err(_) => continue,
            },
        };
        let _ = stream.set_nodelay(true);
        let c = ctx.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let c = c.clone();
                async move { Ok::<_, Infallible>(admin_handle(c, req).await) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
    Ok(())
}

fn authorized(core: &Core, req: &Request<Incoming>) -> bool {
    if core.admin_token.is_empty() {
        return true; // dev mode
    }
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v == format!("Bearer {}", core.admin_token))
        .unwrap_or(false)
}

fn unauthorized() -> Response<DynBody> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .body(
            Full::new(Bytes::from("unauthorized\n"))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn ok(body: Vec<u8>, ctype: &str) -> Response<DynBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", ctype)
        .body(Full::new(Bytes::from(body)).map_err(|never: Infallible| match never {}).boxed_unsync())
        .unwrap()
}

async fn admin_handle(ctx: AdminCtx, req: Request<Incoming>) -> Response<DynBody> {
    let path = req.uri().path().to_string();

    if path == "/healthz" {
        return ok(b"ok\n".to_vec(), "text/plain");
    }

    let snap: Arc<Snapshot> = ctx.snap.load_full();
    let core = &snap.core;

    if !authorized(core, &req) {
        return unauthorized();
    }

    match (req.method(), path.as_str()) {
        (&Method::GET, "/stats") => {
            let s = serde_json::to_vec_pretty(&stats_json(core, &snap.registry)).unwrap_or_default();
            ok(s, "application/json")
        }
        (&Method::GET, "/upstreams") => {
            let v = stats_json(core, &snap.registry);
            let s = serde_json::to_vec_pretty(&v["upstreams"]).unwrap_or_default();
            ok(s, "application/json")
        }
        (&Method::GET, "/metrics") => ok(render_prometheus(core, &snap.registry).into_bytes(), "text/plain; version=0.0.4"),
        (&Method::POST, "/reload") => match ctx.reload() {
            Ok(()) => ok(b"reloaded\n".to_vec(), "text/plain"),
            Err(e) => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(
                    Full::new(Bytes::from(format!("reload failed: {e}\n")))
                        .map_err(|never: Infallible| match never {})
                        .boxed_unsync(),
                )
                .unwrap(),
        },
        _ => ok(b"not found\n".to_vec(), "text/plain"),
    }
}

fn stats_json(core: &Core, registry: &Registry) -> Value {
    let elapsed = core.started.elapsed().as_secs_f64();
    let total = registry.total_requests();
    let upstreams: Vec<Value> = core
        .upstreams
        .iter()
        .map(|u| {
            let hosts: Vec<Value> = u
                .hosts
                .iter()
                .enumerate()
                .map(|(hi, h)| {
                    let mut active = 0usize;
                    let mut requests = 0u64;
                    for s in &registry.shards {
                        active += s.host_active[u.idx][hi].load(Relaxed);
                        requests += s.host_requests[u.idx][hi].load(Relaxed);
                    }
                    json!({
                        "addr": h.addr,
                        "up": h.is_up(),
                        "healthy": h.is_healthy(),
                        "active": active,
                        "requests": requests,
                        "errors": h.errors.load(Relaxed),
                    })
                })
                .collect();
            json!({
                "name": u.name,
                "strategy": match u.strategy {
                    crate::config::Strategy::RoundRobin => "round_robin",
                    crate::config::Strategy::LeastConn => "least_conn",
                },
                "protocol": match u.protocol {
                    crate::config::Protocol::Http1 => "http1",
                    crate::config::Protocol::Http2 => "h2",
                },
                "tls": u.tls.is_some(),
                "retries": u.retries,
                "health_check": u.health_check.is_some(),
                "hosts": hosts,
            })
        })
        .collect();
    json!({
        "uptime_secs": elapsed.round() as u64,
        "requests_total": total,
        "errors_total": registry.total_errors(),
        "in_flight": registry.total_in_flight(),
        "rps": (total as f64 / elapsed.max(1e-9)) as u64,
        "latency_p50_us": registry.latency_percentile(0.50).unwrap_or(0),
        "latency_p90_us": registry.latency_percentile(0.90).unwrap_or(0),
        "latency_p99_us": registry.latency_percentile(0.99).unwrap_or(0),
        "avg_latency_us": registry.avg_latency_us().unwrap_or(0),
        "active_conns": ACTIVE_CONNS.load(Relaxed),
        "tls_terminated": core.tls.is_some(),
        "upstreams": upstreams,
    })
}

fn render_prometheus(core: &Core, registry: &Registry) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(4096);

    let total = registry.total_requests();
    writeln!(s, "# TYPE hyo_requests_total counter").unwrap();
    writeln!(s, "hyo_requests_total {total}").unwrap();
    writeln!(s, "# TYPE hyo_errors_total counter").unwrap();
    writeln!(s, "hyo_errors_total {}", registry.total_errors()).unwrap();
    writeln!(s, "# TYPE hyo_in_flight gauge").unwrap();
    writeln!(s, "hyo_in_flight {}", registry.total_in_flight()).unwrap();
    writeln!(s, "# TYPE hyo_active_conns gauge").unwrap();
    writeln!(s, "hyo_active_conns {}", ACTIVE_CONNS.load(Relaxed)).unwrap();
    writeln!(s, "# TYPE hyo_uptime_seconds gauge").unwrap();
    writeln!(
        s,
        "hyo_uptime_seconds {}",
        core.started.elapsed().as_secs()
    )
    .unwrap();

    // Latency histogram (cumulative over power-of-two microsecond buckets).
    let hist = registry.merged_hist();
    let count: u64 = hist.iter().sum();
    writeln!(s, "# TYPE hyo_request_duration_seconds histogram").unwrap();
    let mut cum = 0u64;
    let mut sum_us: u128 = 0;
    for (b, c) in hist.iter().enumerate() {
        cum += c;
        let upper_s = (1u128 << b.min(62)) as f64 / 1_000_000.0;
        writeln!(s, "hyo_request_duration_seconds_bucket{{le=\"{upper_s:.6}\"}} {cum}").unwrap();
        let mid = ((1u64 << b) / 2).max(1);
        sum_us += (*c as u128) * mid as u128;
    }
    writeln!(s, "hyo_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}").unwrap();
    writeln!(s, "hyo_request_duration_seconds_sum {}", sum_us as f64 / 1_000_000.0).unwrap();
    writeln!(s, "hyo_request_duration_seconds_count {count}").unwrap();

    for u in &core.upstreams {
        for (hi, h) in u.hosts.iter().enumerate() {
            let tag = format!("{{upstream=\"{}\",host=\"{}\"}}", u.name, h.addr);
            let mut active = 0usize;
            let mut requests = 0u64;
            for shard in &registry.shards {
                active += shard.host_active[u.idx][hi].load(Relaxed);
                requests += shard.host_requests[u.idx][hi].load(Relaxed);
            }
            writeln!(s, "# TYPE hyo_host_up gauge").unwrap();
            writeln!(s, "hyo_host_up{tag} {}", u8::from(h.is_up())).unwrap();
            writeln!(s, "# TYPE hyo_host_healthy gauge").unwrap();
            writeln!(s, "hyo_host_healthy{tag} {}", u8::from(h.is_healthy())).unwrap();
            writeln!(s, "# TYPE hyo_host_active gauge").unwrap();
            writeln!(s, "hyo_host_active{tag} {active}").unwrap();
            writeln!(s, "# TYPE hyo_host_requests_total counter").unwrap();
            writeln!(s, "hyo_host_requests_total{tag} {requests}").unwrap();
            writeln!(s, "# TYPE hyo_host_errors_total counter").unwrap();
            writeln!(s, "hyo_host_errors_total{tag} {}", h.errors.load(Relaxed)).unwrap();
        }
    }

    let _ = LAT_BUCKETS;
    s
}








