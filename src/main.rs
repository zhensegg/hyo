use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as AsyncMutex};

use hyo::admin::AdminCtx;
use hyo::core;
use hyo::lb::LbLocal;
use hyo::worker::WorkerCtx;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config_path = std::env::args().nth(1).unwrap_or_else(|| "config.toml".to_string());
    let cfg = hyo::config::Config::load(&config_path)?;
    cfg.validate()?;

    let workers = if cfg.global.workers > 0 {
        cfg.global.workers
    } else {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
    };

    // tracing: json or compact
    {
        use tracing_subscriber::fmt;
        let builder = fmt()
            .with_target(false)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            );
        if cfg.global.log_format == "json" {
            builder.json().init();
        } else {
            builder.init();
        }
    }

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|e| format!("crypto provider: {e:?}"))?;

    let h3_shards = usize::from(cfg.listeners.http.http3);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    // TLS frontend: ACME-managed (dynamic resolver) or static PEM files.
    let tls_front = match &cfg.acme {
        Some(ac) => {
            let f = hyo::tlsfront::dynamic_frontend()?;
            handles.push(hyo::acme::spawn_manager(
                ac.clone(),
                f.resolver.clone(),
                shutdown_rx.clone(),
            ));
            Some(f)
        }
        None => None,
    };
    let snapshot = core::build_snapshot(&cfg, workers, h3_shards, tls_front.clone())?;
    let snap_shared: core::SharedSnap = Arc::new(ArcSwap::from_pointee(snapshot));

    eprintln!(
        "[hyo] config: {} upstream(s), {} route(s), {} worker thread(s), tls={} acme={}",
        cfg.upstreams.len(),
        cfg.routes.len(),
        workers,
        tls_front.is_some(),
        cfg.acme.is_some(),
    );

    let n_upstreams = cfg.upstreams.len();
    let listeners = make_listeners(&cfg.listeners.http.addr, workers)?;

    // L4 listeners: SNI passthrough routers.
    for sl in &cfg.listeners.sni {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        let addr = sl.addr.clone();
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("sni runtime");
            if let Err(e) = rt.block_on(async move {
                let std_l = std::net::TcpListener::bind(&addr)?;
                std_l.set_nonblocking(true)?;
                let listener = tokio::net::TcpListener::from_std(std_l)?;
                hyo::l4::run_sni(listener, addr, snap, shutdown).await
            }) {
                eprintln!("[hyo] sni error: {e}");
            }
        }));
    }

    // L4 listeners: UDP relays.
    for ul in &cfg.listeners.udp {
        let shutdown = shutdown_rx.clone();
        let ucfg = ul.clone();
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("udp runtime");
            if let Err(e) = rt.block_on(async move { hyo::l4::run_udp(ucfg, shutdown).await }) {
                eprintln!("[hyo] udp error: {e}");
            }
        }));
    }

    // HTTP/3 (QUIC) frontend on its own runtime thread.
    if cfg.listeners.http.http3 {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        let addr: std::net::SocketAddr = cfg.listeners.http.addr.parse()?;
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("http3 runtime");
            let ctx = Arc::new(WorkerCtx {
                snap,
                shard_idx: workers, // dedicated extra shard for h3
                lb: LbLocal::new(n_upstreams),
                pool: AsyncMutex::new(hyo::pool::Pool::new(
                    cfg.global.pool_max_idle,
                    Duration::from_secs(cfg.global.pool_idle_timeout_secs),
                )),
            });
            if let Err(e) = rt.block_on(async move { hyo::http3::run(addr, ctx.snap.clone(), ctx, shutdown).await }) {
                eprintln!("[hyo] http3 error: {e}");
            }
        }));
    }
    // Health checks (reload-aware).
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

    // Admin + hot reload endpoint.
    {
        let admin_ctx = AdminCtx {
            snap: snap_shared.clone(),
            config_path: config_path.clone(),
            workers,
            tls_front: tls_front.clone(),
            lock: Arc::new(std::sync::Mutex::new(())),
        };
        let shutdown = shutdown_rx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("admin runtime");
            if let Err(e) = rt.block_on(async move { hyo::admin::run_admin(admin_ctx, shutdown).await }) {
                tracing::error!(target: "hyo", "admin error: {e}");
            }
        });
    }

    // SIGHUP -> hot reload (unix).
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
                    match admin_ctx.reload() {
                        Ok(()) => {}
                        Err(e) => tracing::error!(target: "hyo", "SIGHUP reload failed: {e}"),
                    }
                }
            });
        });
    }

    for (i, l) in listeners.into_iter().enumerate() {
        let ctx = Arc::new(WorkerCtx {
            snap: snap_shared.clone(),
            shard_idx: i,
            lb: LbLocal::new(cfg.upstreams.len()),
            pool: AsyncMutex::new(hyo::pool::Pool::new(
                cfg.global.pool_max_idle,
                Duration::from_secs(cfg.global.pool_idle_timeout_secs),
            )),
        });
        let shutdown = shutdown_tx.subscribe();
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("worker runtime");
            let res = rt.block_on(async move {
                let listener = TcpListener::from_std(l)?;
                hyo::worker::run_worker(listener, ctx, shutdown).await
            });
            if let Err(e) = res {
                eprintln!("[hyo] worker {i} error: {e}");
            }
        }));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("[hyo] shutting down");
        let _ = shutdown_tx.send(true);
        tokio::time::sleep(Duration::from_secs(10)).await; // drain grace
    });

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// N listeners: SO_REUSEPORT per-worker binds on unix (kernel load balancing),
/// single shared acceptor elsewhere.
fn make_listeners(addr: &str, n: usize) -> Result<Vec<std::net::TcpListener>, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let sa: std::net::SocketAddr = addr.parse()?;
        let domain = if sa.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
        match (|| -> std::io::Result<Vec<std::net::TcpListener>> {
            (0..n)
                .map(|_| {
                    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
                    sock.set_reuse_port(true)?;
                    sock.bind(&sa.into())?;
                    sock.listen(4096)?;
                    Ok(sock.into())
                })
                .collect()
        })() {
            Ok(v) => {
                for l in &v {
                    l.set_nonblocking(true)?;
                }
                return Ok(v);
            }
            Err(e) => eprintln!("[hyo] reuseport bind failed ({e}), falling back to shared socket"),
        }
    }
    let first = std::net::TcpListener::bind(addr)?;
    first.set_nonblocking(true)?;
    Ok(vec![first])
}





