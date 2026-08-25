use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper::{Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::config::{HealthCheck, Protocol};
use crate::core::SharedSnap;

pub async fn run(snap: SharedSnap, shutdown: watch::Receiver<bool>) {
    let mut last_probe: HashMap<String, Instant> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut shutdown = shutdown;
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tick.tick() => {}
        }
        let snapshot = snap.load_full();
        for up in &snapshot.core.upstreams {
            let Some(hc) = &up.health_check else { continue };
            let interval = Duration::from_secs(hc.interval_secs.max(1));
            let key = format!("{}#{}", up.name, up.idx);
            let now = Instant::now();
            if last_probe.get(&key).is_some_and(|t| now.duration_since(*t) < interval) {
                continue;
            }
            last_probe.insert(key, now);
            probe_all(up, hc).await;
        }
    }
}

async fn probe_all(
    up: &Arc<crate::lb::Upstream>,
    hc: &HealthCheck,
) {
    let mut handles = Vec::with_capacity(up.hosts.len());
    for host in &up.hosts {
        let host = host.clone();
        let path = hc.path.clone();
        let proto = up.protocol;
        let timeout = Duration::from_millis(hc.timeout_ms.max(100));
        handles.push(tokio::spawn(async move {
            let ok = match proto {
                Protocol::Http2 => tokio::time::timeout(timeout, h2_ok(&host.addr, &path))
                    .await
                    .unwrap_or(false),
                Protocol::Http1 => tokio::time::timeout(timeout, tcp_ok(&host.addr, &path))
                    .await
                    .unwrap_or(false),
            };
            host.set_healthy(ok);
            if !ok {
                tracing::warn!(target: "hyo", "health check FAILED for {}", host.addr);
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
}

async fn h2_ok(addr: &std::net::SocketAddr, path: &str) -> bool {
    let s = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = s.set_nodelay(true);
    let (mut tx, conn) = match http2::handshake(TokioExecutor::new(), TokioIo::new(s)).await {
        Ok(x) => x,
        Err(_) => return false,
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("http://{addr}{path}");
    let req = match Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Full::new(Bytes::new()))
    {
        Ok(r) => r,
        Err(_) => return false,
    };
    if let Ok(resp) = tx.send_request(req).await {
        return resp.status().is_success();
    }
    false
}

async fn tcp_ok(addr: &std::net::SocketAddr, path: &str) -> bool {
    let mut s = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => return false,
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let n = match s.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return false,
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.split_whitespace()
        .nth(1)
        .map(|code| code.starts_with('2'))
        .unwrap_or(false)
}
