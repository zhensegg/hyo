mod proxy;

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hyo::admin::AdminCtx;
use hyo::core;
use hyo::lb::LbLocal;

use proxy::Shared;

fn main() {
    let config_path = std::env::args().nth(1).unwrap_or_else(|| "config.toml".to_string());
    if let Err(e) = run(config_path) {
        eprintln!("[hyo-uring] fatal: {e}");
        std::process::exit(1);
    }
}

fn run(config_path: String) -> Result<(), String> {
    let cfg = hyo::config::Config::load(&config_path).map_err(|e| e.to_string())?;
    cfg.validate().map_err(|e| e.to_string())?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|e| format!("crypto provider: {e:?}"))?;

    let workers = std::env::var("HYO_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or_else(|| {
            if cfg.global.workers > 0 {
                cfg.global.workers
            } else {
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
            }
        });

    let snapshot = core::build_snapshot(&cfg, workers)?;
    let snap_shared: core::SharedSnap = Arc::new(ArcSwap::from_pointee(snapshot));

    eprintln!(
        "[hyo-uring] config: {} upstream(s), {} route(s), {} worker thread(s) (monoio/io_uring)",
        snap_shared.load().core.upstreams.len(),
        cfg.routes.len(),
        workers
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Ctrl+C -> stop flag for workers + watch for background services.
    {
        let flag = stop_flag.clone();
        let mut tx = shutdown_tx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("signal runtime");
            rt.block_on(async move {
                let _ = tokio::signal::ctrl_c().await;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = tx.send(true);
            });
        });
    }

    // Health checks (tokio thread).
    {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("health runtime");
            rt.block_on(async move { hyo::health::run(snap, shutdown).await });
        });
    }

    // Admin (+ hot reload endpoint).
    {
        let admin_ctx = AdminCtx {
            snap: snap_shared.clone(),
            config_path: config_path.clone(),
            workers,
            lock: Arc::new(std::sync::Mutex::new(())),
        };
        let shutdown = shutdown_rx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("admin runtime");
            if let Err(e) = rt.block_on(async move { hyo::admin::run_admin(admin_ctx, shutdown).await }) {
                eprintln!("[hyo-uring] admin error: {e}");
            }
        });
    }

    // SIGHUP -> reload (unix).
    #[cfg(unix)]
    {
        let admin_ctx = AdminCtx {
            snap: snap_shared.clone(),
            config_path: config_path.clone(),
            workers,
            lock: Arc::new(std::sync::Mutex::new(())),
        };
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("sighup runtime");
            rt.block_on(async move {
                let mut sig =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                while sig.recv().await.is_some() {
                    if let Err(e) = admin_ctx.reload() {
                        tracing::error!(target: "hyo", "SIGHUP reload failed: {e}");
                    }
                }
            });
        });
    }

    let listeners = make_listeners(&cfg.listeners.http.addr, workers)?;

    let n_upstreams = cfg.upstreams.len();
    let mut handles = Vec::with_capacity(workers);
    for (i, l) in listeners.into_iter().enumerate() {
        let snap = snap_shared.clone();
        let stop = stop_flag.clone();
        handles.push(std::thread::spawn(move || {
            // Rc is not Send: build Shared inside the worker thread.
            let shared = Rc::new(Shared {
                snap,
                shard_idx: i,
                shutdown: stop,
                lb: LbLocal::new(n_upstreams),
                pools: std::cell::RefCell::new(HashMap::new()),
                max_idle: cfg.global.pool_max_idle,
                idle_timeout: Duration::from_secs(cfg.global.pool_idle_timeout_secs),
                tls_cache: std::cell::RefCell::new(proxy::TlsCache::default()),
            });
            #[cfg(not(target_os = "linux"))]
            {
                let _ = &shared;
                eprintln!("[hyo-uring] requires linux/io_uring");
                return;
            }
            #[cfg(target_os = "linux")]
            {
                let rt = match monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                    .enable_timer()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        eprintln!(
                            "[hyo-uring] worker {i}: io_uring unavailable ({e}); \
                             run container with seccomp=unconfined"
                        );
                        return;
                    }
                };
                let mut rt = rt;
                let res = rt.block_on(async move {
                    let listener = monoio::net::TcpListener::from_std(l)?;
                    proxy::accept_loop(listener, shared).await;
                    Ok::<(), std::io::Error>(())
                });
                if let Err(e) = res {
                    eprintln!("[hyo-uring] worker {i} error: {e}");
                }
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(target_family = "unix")]
fn make_listeners(addr: &str, n: usize) -> Result<Vec<std::net::TcpListener>, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sa: std::net::SocketAddr = addr.parse().map_err(|e| format!("{addr}: {e}"))?;
    let domain = if sa.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    (0..n)
        .map(|_| {
            let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
                .map_err(|e| e.to_string())?;
            sock.set_reuse_port(true).map_err(|e| e.to_string())?;
            sock.bind(&sa.into()).map_err(|e| e.to_string())?;
            sock.listen(4096).map_err(|e| e.to_string())?;
            let l: std::net::TcpListener = sock.into();
            l.set_nonblocking(true).map_err(|e| e.to_string())?;
            Ok(l)
        })
        .collect()
}

#[cfg(not(target_family = "unix"))]
fn make_listeners(_addr: &str, n: usize) -> Result<Vec<std::net::TcpListener>, String> {
    Ok(Vec::new())
}


