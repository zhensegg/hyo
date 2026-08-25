use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as AsyncMutex};

use hyo::admin::AdminCtx;
use hyo::core;
use hyo::lb::LbLocal;
use hyo::worker::WorkerCtx;

#[cfg(all(unix, feature = "takeover"))]
use std::os::unix::io::RawFd;
#[cfg(not(all(unix, feature = "takeover")))]
type RawFd = i32;

/// Windows/no-feature shim: takeover is a unix capability.
fn tcp_from_fd(fd: RawFd) -> Result<std::net::TcpListener, String> {
    #[cfg(all(unix, feature = "takeover"))]
    {
        return hyo::takeover::tcp_from_fd(fd).map_err(|e| e.to_string());
    }
    #[cfg(not(all(unix, feature = "takeover")))]
    {
        let _ = fd;
        Err("takeover requires unix + takeover feature".into())
    }
}

fn udp_from_fd(fd: RawFd) -> Result<std::net::UdpSocket, String> {
    #[cfg(all(unix, feature = "takeover"))]
    {
        return hyo::takeover::udp_from_fd(fd).map_err(|e| e.to_string());
    }
    #[cfg(not(all(unix, feature = "takeover")))]
    {
        let _ = fd;
        Err("takeover requires unix + takeover feature".into())
    }
}

#[cfg(all(unix, feature = "takeover"))]
use std::os::unix::io::AsRawFd;

#[cfg(feature = "pin_workers")]
fn pin_worker(i: usize) {
    if let Some(ids) = core_affinity::get_core_ids() {
        if let Some(id) = ids.get(i % ids.len()) {
            core_affinity::set_for_current(*id);
        }
    }
}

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

    // ---- listeners: bind (or take over) everything up front ----
    // Canonical FD order for hot upgrade:
    //   [http x workers][admin][sni x M][udp x K]
    #[cfg(all(unix, feature = "takeover"))]
    let takeover_path_env = std::env::var("HYO_TAKEOVER_SOCK").ok();
    #[cfg(not(all(unix, feature = "takeover")))]
    let takeover_path_env: Option<String> = None;

    let sni_count = cfg.listeners.sni.len();
    let udp_count = cfg.listeners.udp.len();
    let total_fds = workers + 1 + sni_count + udp_count;
    let mut fd_cursor = 0usize;
    let mut takeover_fds: Option<Vec<RawFd>> = None;
    #[cfg(all(unix, feature = "takeover"))]
    let mut takeover_send_fds: Vec<RawFd> = Vec::new();
    if let Some(path) = &takeover_path_env {
        #[cfg(all(unix, feature = "takeover"))]
        {
            takeover_fds =
                Some(hyo::takeover::recv_listener_fds(path, total_fds).map_err(|e| e.to_string())?);
            eprintln!("[hyo] hot upgrade: took over {total_fds} listener fds");
        }
    }

    let mut http_listeners: Vec<std::net::TcpListener> = Vec::new();
    for _ in 0..workers {
        let l = match &takeover_fds {
            Some(fds) => tcp_from_fd(fds[fd_cursor])?,
            None => make_listeners(&cfg.listeners.http.addr, workers)?.remove(0),
        };
        #[cfg(all(unix, feature = "takeover"))]
        takeover_send_fds.push(l.as_raw_fd());
        fd_cursor += 1;
        http_listeners.push(l);
    }
    let admin_listener = match &takeover_fds {
        Some(fds) => tcp_from_fd(fds[fd_cursor])?,
        None => {
            let l = std::net::TcpListener::bind(&cfg.admin.addr)?;
            l.set_nonblocking(true)?;
            l
        }
    };
    #[cfg(all(unix, feature = "takeover"))]
    takeover_send_fds.push(admin_listener.as_raw_fd());
    fd_cursor += 1;
    let mut sni_listeners = Vec::new();
    for sl in &cfg.listeners.sni {
        let l = match &takeover_fds {
            Some(fds) => tcp_from_fd(fds[fd_cursor])?,
            None => {
                let l = std::net::TcpListener::bind(&sl.addr)?;
                l.set_nonblocking(true)?;
                l
            }
        };
        #[cfg(all(unix, feature = "takeover"))]
        takeover_send_fds.push(l.as_raw_fd());
        fd_cursor += 1;
        sni_listeners.push(l);
    }
    let mut udp_sockets = Vec::new();
    for ul in &cfg.listeners.udp {
        let s = match &takeover_fds {
            Some(fds) => udp_from_fd(fds[fd_cursor])?,
            None => {
                let s = std::net::UdpSocket::bind(&ul.addr)?;
                s.set_nonblocking(true)?;
                s
            }
        };
        #[cfg(all(unix, feature = "takeover"))]
        takeover_send_fds.push(s.as_raw_fd());
        fd_cursor += 1;
        udp_sockets.push(s);
    }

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
        "[hyo] config: {} upstream(s), {} route(s), {} worker thread(s), tls={} acme={} takeover={}",
        cfg.upstreams.len(),
        cfg.routes.len(),
        workers,
        tls_front.is_some(),
        cfg.acme.is_some(),
        takeover_path_env.is_some(),
    );

    let n_upstreams = cfg.upstreams.len();

    // Health checks.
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

    // Admin (pre-bound listener).
    {
        let admin_ctx = AdminCtx {
            snap: snap_shared.clone(),
            config_path: config_path.clone(),
            workers,
            tls_front: tls_front.clone(),
            lock: Arc::new(std::sync::Mutex::new(())),
        };
        let shutdown = shutdown_rx.clone();
        let l = admin_listener;
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("admin runtime");
            if let Err(e) =
                rt.block_on(async move { hyo::admin::run_admin(admin_ctx, l, shutdown).await })
            {
                eprintln!("[hyo] admin error: {e}");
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
            tls_front: tls_front.clone(),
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
                        eprintln!("[hyo] SIGHUP reload failed: {e}");
                    }
                }
            });
        });
    }

    // HTTP workers (thread-per-core).
    for (i, l) in http_listeners.into_iter().enumerate() {
        let ctx = Arc::new(WorkerCtx {
            snap: snap_shared.clone(),
            shard_idx: i,
            lb: LbLocal::new(n_upstreams),
            pool: AsyncMutex::new(hyo::pool::Pool::new(
                cfg.global.pool_max_idle,
                Duration::from_secs(cfg.global.pool_idle_timeout_secs),
            )),
        });
        let shutdown = shutdown_tx.subscribe();
        #[cfg(feature = "pin_workers")]
        pin_worker(i);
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

    // HTTP/3 (QUIC) frontend on its own runtime thread.
    if cfg.listeners.http.http3 {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        let addr: std::net::SocketAddr = cfg.listeners.http.addr.parse()?;
        #[cfg(feature = "pin_workers")]
        pin_worker(workers);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("http3 runtime");
            let ctx = Arc::new(WorkerCtx {
                snap,
                shard_idx: workers,
                lb: LbLocal::new(n_upstreams),
                pool: AsyncMutex::new(hyo::pool::Pool::new(
                    cfg.global.pool_max_idle,
                    Duration::from_secs(cfg.global.pool_idle_timeout_secs),
                )),
            });
            if let Err(e) =
                rt.block_on(async move { hyo::http3::run(addr, ctx.snap.clone(), ctx, shutdown).await })
            {
                eprintln!("[hyo] http3 error: {e}");
            }
        }));
    }

    // SNI passthrough routers (pre-bound).
    for sl in &cfg.listeners.sni {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        let addr = sl.addr.clone();
        let l = sni_listeners.remove(0);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("sni runtime");
            if let Err(e) = rt.block_on(async move {
                let listener = TcpListener::from_std(l)?;
                hyo::l4::run_sni(listener, addr, snap, shutdown).await
            }) {
                eprintln!("[hyo] sni error: {e}");
            }
        }));
    }

    // UDP relays (pre-bound).
    for ul in &cfg.listeners.udp {
        let shutdown = shutdown_rx.clone();
        let target = ul.target.clone();
        let timeout = ul.idle_timeout_secs;
        let s = udp_sockets.remove(0);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("udp runtime");
            if let Err(e) =
                rt.block_on(async move { hyo::l4::run_udp(s, target, timeout, shutdown).await })
            {
                eprintln!("[hyo] udp error: {e}");
            }
        }));
    }

    // Parent only: serve hot-upgrade handoffs to a future instance.
    #[cfg(all(unix, feature = "takeover"))]
    if takeover_path_env.is_none() {
        let path = hyo::takeover::sock_path(&cfg.listeners.http.addr);
        let all_fds: Vec<RawFd> = takeover_send_fds.clone();
        let tx = shutdown_tx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("takeover runtime");
            if let Err(e) =
                rt.block_on(async move { hyo::takeover::serve_takeover(path, Arc::new(all_fds), tx, shutdown_rx).await })
            {
                eprintln!("[hyo] takeover error: {e}");
            }
        });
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

/// Bind or take over a TCP listener depending on the takeover mode.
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





