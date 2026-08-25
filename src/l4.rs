//! L4 listeners: TLS passthrough router (SNI) and raw UDP session relay.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::config::{SniRoute, UdpListener};
use crate::core::SharedSnap;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

// ---------------- SNI router ----------------

/// Extract SNI from a (possibly partial is NOT supported) full first TLS record.
fn parse_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 6 || buf[0] != 0x16 {
        return None; // not a handshake record
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = 5 + rec_len;
    if buf.len() < end {
        return None;
    }
    let hs = &buf[5..end];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    let hs = &hs[4..(4 + hs_len).min(hs.len())];

    let mut p = 2usize; // client version
    p += 32; // random
    if p >= hs.len() {
        tracing::debug!(target: "hyo", "sni-parse stop: eof before sid");
        return None;
    }
    let sid = hs[p] as usize;
    p += 1 + sid;
    if p + 2 > hs.len() {
        tracing::debug!(target: "hyo", "sni-parse stop: eof before ciphers");
        return None;
    }
    let cs = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2 + cs;
    if p >= hs.len() {
        tracing::debug!(target: "hyo", "sni-parse stop: eof before comp");
        return None;
    }
    let comp = hs[p] as usize;
    p += 1 + comp;
    if p + 2 > hs.len() {
        tracing::debug!(target: "hyo", "sni-parse stop: eof before ext");
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(hs.len());

    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let elen = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        let dstart = p + 4;
        let dend = (dstart + elen).min(ext_end);
        if dstart > dend {
            break;
        }
        if etype == 0x0000 && dend - dstart >= 5 {
            let d = &hs[dstart..dend];
            // ServerNameList: u16 list_len, then entries of [u8 type][u16 len][name]
            let list_len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if d.len() >= 2 + list_len && list_len >= 3 {
                let name_type = d[2];
                let name_len = u16::from_be_bytes([d[3], d[4]]) as usize;
                if name_type == 0 && d.len() >= 5 + name_len {
                    return Some(String::from_utf8_lossy(&d[5..5 + name_len]).into_owned());
                }
            }
        }
        p = dend;
    }
    None
}

fn sni_matches(route_name: &str, sni: &str) -> bool {
    match route_name.strip_prefix("*.") {
        Some(suffix) => sni.ends_with(suffix),
        None => route_name == sni,
    }
}

fn pick_target(routes: &[SniRoute], default: &Option<String>, sni: Option<&str>) -> Option<String> {
    if let Some(sni) = sni {
        for r in routes {
            if sni_matches(&r.name, sni) {
                return Some(r.target.clone());
            }
        }
    }
    default.clone()
}

pub async fn run_sni(
    listener: TcpListener,
    bind_addr: String,
    snap: SharedSnap,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    eprintln!("[hyo] sni listening on tcp://{bind_addr} (passthrough)");
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => break,
            s = listener.accept() => match s {
                Ok((s, _)) => s,
                Err(_) => break,
            },
        };
        let _ = stream.set_nodelay(true);
        let snap = snap.clone();
        let bind = bind_addr.clone();
        tokio::spawn(async move {
            let _ = handle_sni(snap, bind, stream).await;
        });
    }
    Ok(())
}

async fn handle_sni(snap: SharedSnap, bind_addr: String, mut down: TcpStream) -> std::io::Result<()> {
    // Peek the full first TLS record.
    let mut peeked = vec![0u8; 4096];
    let mut filled = 0usize;
    let complete = loop {
        if filled >= 5 {
            let rec_len = u16::from_be_bytes([peeked[3], peeked[4]]) as usize;
            if filled >= 5 + rec_len {
                break true;
            }
        }
        if filled >= peeked.len() {
            break false;
        }
        let n = down.read(&mut peeked[filled..]).await?;
        if n == 0 {
            return Ok(());
        }
        filled += n;
    };
    let _ = complete;

    let sni = parse_client_hello_sni(&peeked[..filled]);
    let snapshot = snap.load();
    let table = snapshot.core.sni.get(&bind_addr);
    let target = match table {
        Some((routes, default)) => pick_target(routes, default, sni.as_deref()),
        None => None,
    };
    let Some(target) = target else {
        tracing::debug!(target: "hyo", "sni {}: no route (sni={:?})", bind_addr, sni);
        return Ok(());
    };
    drop(snapshot);

    let mut up = TcpStream::connect(&target).await?;
    let _ = up.set_nodelay(true);
    up.write_all(&peeked[..filled]).await?;

    let (mut dr, mut dw) = down.into_split();
    let (mut ur, mut uw) = up.into_split();
    let c2u = tokio::spawn(async move { tokio::io::copy(&mut dr, &mut uw).await });
    let u2c = tokio::spawn(async move { tokio::io::copy(&mut ur, &mut dw).await });
    let _ = tokio::join!(c2u, u2c);
    Ok(())
}

// ---------------- UDP relay ----------------

struct Session {
    sock: Arc<UdpSocket>,
    last_used: Instant,
    reader_spawned: bool,
}

pub struct UdpSessionTable {
    main: Arc<UdpSocket>,
    map: Mutex<HashMap<SocketAddr, Session>>,
    idle_timeout: Duration,
}

impl UdpSessionTable {
    fn get_or_create(
        self: &Arc<Self>,
        peer: SocketAddr,
        target: SocketAddr,
        spawn_reader: &mut bool,
    ) -> std::io::Result<Arc<UdpSocket>> {
        let mut map = self.map.lock().unwrap();

        if let Some(s) = map.get_mut(&peer) {
            s.last_used = Instant::now();
            return Ok(s.sock.clone());
        }
        let upstream = std::net::UdpSocket::bind(if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        upstream.connect(target)?;
        upstream.set_nonblocking(true)?;
        let sock = Arc::new(UdpSocket::from_std(upstream)?);
        map.insert(peer, Session { sock: sock.clone(), last_used: Instant::now(), reader_spawned: false });
        *spawn_reader = true;
        Ok(sock)
    }

    fn mark_reader_spawned(&self, peer: &SocketAddr) {
        if let Some(s) = self.map.lock().unwrap().get_mut(peer) {
            s.reader_spawned = true;
        }
    }

    fn sweep(&self) {
        let now = Instant::now();
        self.map
            .lock()
            .unwrap()
            .retain(|_, s| now.duration_since(s.last_used) < self.idle_timeout);
    }

    fn touch(&self, peer: &SocketAddr) {
        if let Some(s) = self.map.lock().unwrap().get_mut(peer) {
            s.last_used = Instant::now();
        }
    }
}

pub async fn run_udp(
    std_sock: std::net::UdpSocket,
    target_str: String,
    idle_timeout_secs: u64,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    use std::net::ToSocketAddrs;
    let target: SocketAddr = target_str
        .to_socket_addrs()
        .map_err(|e| format!("udp target {target_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("udp target {target_str} did not resolve"))?;

    let main_sock = Arc::new(UdpSocket::from_std(std_sock)?);
    let table = Arc::new(UdpSessionTable {
        main: main_sock.clone(),
        map: Mutex::new(HashMap::new()),
        idle_timeout: Duration::from_secs(idle_timeout_secs.max(5)),
    });
    eprintln!("[hyo] udp relay listening on udp://{} -> {}", main_sock.local_addr().map(|a| a.to_string()).unwrap_or_default(), target_str);

    // Downstream direction: one task per session socket.
    {
        let table = table.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                table.sweep();
            }
        });
    }

    let mut buf = vec![0u8; 65_507];
    loop {
        let (len, peer) = tokio::select! {
            _ = shutdown.changed() => break,
            r = main_sock.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(_) => break,
            },
        };
        let mut spawn_reader = false;
        let sess = match table.get_or_create(peer, target, &mut spawn_reader) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(target: "hyo", "udp session create failed: {e}");
                continue;
            }
        };
        table.touch(&peer);
        if let Err(e) = sess.send(&buf[..len]).await {
            tracing::debug!(target: "hyo", "udp send failed: {e}");
        }
        // Downstream reader per new session.
        if spawn_reader {
            let table = table.clone();
            tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65_507];
                    loop {
                        match sess.recv(&mut rbuf).await {
                            Ok(n) => {
                                if table.main.send_to(&rbuf[..n], peer).await.is_err() {
                                    break;
                                }
                                table.touch(&peer);
                            }
                            Err(_) => break,
                        }
                    }
                });
        }
    }
    Ok(())
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<UdpSessionTable>();
};








