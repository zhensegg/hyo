//! Minimal wrk-style load generator for benchmarking hyo.
//!
//! Usage: bench.exe <host:port> <path> <connections> <seconds> <threads> [--h2]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::rt::TokioExecutor;
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 6 {
        eprintln!("usage: bench <host:port> <path> <connections> <seconds> <threads> [--h2]");
        std::process::exit(1);
    }
    let host = args[1].clone();
    let path = args[2].clone();
    let conns: usize = args[3].parse().unwrap();
    let secs: u64 = args[4].parse().unwrap();
    let threads: usize = args[5].parse().unwrap();
    let h2 = args.get(6).map(|s| s == "--h2").unwrap_or(false);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let total = Arc::new(AtomicU64::new(0));
        let errs = Arc::new(AtomicU64::new(0));
        let lats: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

        let mut tasks = Vec::new();
        for _ in 0..conns {
            let host = host.clone();
            let path = path.clone();
            let total = total.clone();
            let errs = errs.clone();
            let lats = lats.clone();
            let fut: Pin<Box<dyn Future<Output = ()> + Send>> = if h2 {
                Box::pin(h2_task(
                    host.clone(),
                    path.clone(),
                    total.clone(),
                    errs.clone(),
                    lats.clone(),
                ))
            } else {
                Box::pin(conn_task(
                    host.clone(),
                    path.clone(),
                    total.clone(),
                    errs.clone(),
                    lats.clone(),
                ))
            };
            tasks.push(tokio::spawn(fut));
        }

        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        let elapsed = secs as f64;
        let done = total.load(Ordering::Relaxed);
        let failed = errs.load(Ordering::Relaxed);
        let mut v = lats.lock().unwrap().clone();
        v.sort_unstable();
        let n = v.len();
        let pct = |p: f64| -> u64 {
            if n == 0 {
                0
            } else {
                v[(((n as f64) * p).floor() as usize).min(n - 1)]
            }
        };
        let avg = if n == 0 { 0 } else { v.iter().sum::<u64>() / n as u64 };
        let max = v.last().copied().unwrap_or(0);
        println!(
            "proto={} threads={} conns={} secs={} rps={:.0} avg_us={} p50_us={} p95_us={} p99_us={} max_us={} errors={}",
            if h2 { "h2" } else { "h1" },
            threads,
            conns,
            secs,
            done as f64 / elapsed,
            avg,
            pct(0.50),
            pct(0.95),
            pct(0.99),
            max,
            failed
        );
        for t in tasks {
            t.abort();
        }
    });
}

async fn h2_task(
    host: String,
    path: String,
    total: Arc<AtomicU64>,
    errs: Arc<AtomicU64>,
    lats: Arc<Mutex<Vec<u64>>>,
) {
    let client: LegacyClient<HttpConnector, Full<Bytes>> =
        LegacyClient::builder(TokioExecutor::new())
            .http2_only(true)
            .pool_max_idle_per_host(usize::MAX)
            .build(HttpConnector::new());
    let uri = format!("http://{host}{path}");
    loop {
        let t0 = Instant::now();
        let req = Request::builder()
            .uri(uri.clone())
            .body(Full::new(Bytes::new()))
            .unwrap();
        match client.request(req).await {
            Ok(_) => {
                lats.lock().unwrap().push(t0.elapsed().as_micros() as u64);
                total.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                if errs.fetch_add(1, Ordering::Relaxed) == 0 {
                    eprintln!("[bench-h2] first error: {e}");
                }
            }
        }
    }
}

async fn conn_task(
    host: String,
    path: String,
    total: Arc<AtomicU64>,
    errs: Arc<AtomicU64>,
    lats: Arc<Mutex<Vec<u64>>>,
) {
    let mut s = match TcpStream::connect(&host).await {
        Ok(s) => s,
        Err(_) => {
            errs.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let _ = s.set_nodelay(true);
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
    let mut acc: Vec<u8> = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    loop {
        let t0 = Instant::now();
        if s.write_all(req.as_bytes()).await.is_err() {
            errs.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let header_end = loop {
            if let Some(p) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            match s.read(&mut buf).await {
                Ok(0) => {
                    errs.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Ok(n) => acc.extend_from_slice(&buf[..n]),
                Err(_) => {
                    errs.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        };
        let head = std::str::from_utf8(&acc[..header_end]).unwrap_or("");
        let cl = head
            .lines()
            .find_map(|l| {
                let mut it = l.splitn(2, ':');
                if it
                    .next()
                    .map(|k| k.trim().eq_ignore_ascii_case("content-length"))
                    .unwrap_or(false)
                {
                    it.next().and_then(|v| v.trim().parse::<usize>().ok())
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let need = header_end + cl;
        while acc.len() < need {
            match s.read(&mut buf).await {
                Ok(0) => {
                    errs.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Ok(n) => acc.extend_from_slice(&buf[..n]),
                Err(_) => {
                    errs.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        acc.drain(..need);
        lats.lock().unwrap().push(t0.elapsed().as_micros() as u64);
        total.fetch_add(1, Ordering::Relaxed);
    }
}