use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Instant;

use monoio::buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut};
use monoio::io::{AsyncReadRent, AsyncWriteRent, AsyncWriteRentExt, Split, Splitable};
use monoio::net::TcpStream;
use monoio_rustls::{TlsAcceptor as MonoAcceptor, TlsConnector as MonoConnector};

use hyo::lb::{Host, LbLocal};

fn nc() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::NotConnected)
}

const MAX_HEAD: usize = 64 * 1024;
const BUF_CHUNK: usize = 16 * 1024;

pub struct Shared {
    pub snap: hyo::core::SharedSnap,
    pub shard_idx: usize,
    pub shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub lb: LbLocal,
    pub pools: RefCell<HashMap<SocketAddr, VecDeque<(CliIo, Instant)>>>,
    pub max_idle: usize,
    pub idle_timeout: std::time::Duration,
    /// Cached monoio TLS artifacts, invalidated when the snapshot changes.
    pub tls_cache: RefCell<TlsCache>,
}

#[derive(Default)]
pub struct TlsCache {
    gen: usize,
    pin: Option<Arc<hyo::core::Core>>,
    /// Server config with ALPN narrowed to http/1.1 (no h2 codec on uring).
    server: Option<Arc<rustls::ServerConfig>>,
    clients: HashMap<usize, Arc<MonoConnector>>,
}

impl Shared {
    fn tls_view(&self) -> std::cell::Ref<'_, TlsCache> {
        let mut cache = self.tls_cache.borrow_mut();
        let snap = self.snap.load();
        let gen = Arc::as_ptr(&snap.core) as usize;
        if cache.gen != gen || cache.pin.is_none() {
            cache.gen = gen;
            cache.pin = Some(snap.core.clone());
            cache.server = snap.core.tls_server.as_ref().map(|holder| {
                let mut sc = holder.load_full().as_ref().clone();
                sc.alpn_protocols = vec![b"http/1.1".to_vec()];
                Arc::new(sc)
            });
            cache.clients.clear();
            for up in &snap.core.upstreams {
                if !up.tls_enabled {
                    continue;
                }
                match build_mono_connector(up.ca_cert_path.as_deref()) {
                    Ok(c) => {
                        cache.clients.insert(up.idx, Arc::new(c));
                    }
                    Err(e) => {
                        tracing::error!(target: "hyo", "upstream {}: tls disabled: {e}", up.name);
                    }
                }
            }
        }
        drop(snap);
        drop(cache);
        RefCell::borrow(&self.tls_cache)
    }

    fn client_tls(&self, up_idx: usize) -> Option<Arc<MonoConnector>> {
        self.tls_view().clients.get(&up_idx).cloned()
    }
}

fn build_mono_connector(ca_path: Option<&str>) -> Result<MonoConnector, String> {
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
    Ok(MonoConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )))
}

impl Shared {
    fn take_idle(&self, addr: SocketAddr) -> Option<CliIo> {
        let mut p = self.pools.borrow_mut();
        let q = p.get_mut(&addr)?;
        let now = Instant::now();
        while let Some((_, t)) = q.back() {
            if now.duration_since(*t) > self.idle_timeout {
                q.pop_back();
            } else {
                break;
            }
        }
        q.pop_back().map(|(s, _)| s)
    }

    fn put_idle(&self, addr: SocketAddr, s: CliIo) {
        let mut p = self.pools.borrow_mut();
        let q = p.entry(addr).or_default();
        if q.len() < self.max_idle {
            q.push_back((s, Instant::now()));
        } // else: dropped -> closed
    }
}

// ---------- buffered conn ----------

/// Downstream socket: plain TCP or TLS (http/1.1 only on uring).
pub enum SrvIo {
    Plain(TcpStream),
    Tls(monoio_rustls::ServerTlsStream<TcpStream>),
    /// Placeholder left behind when ownership is moved out (upgrade pump).
    Dead,
}

/// Upstream socket: plain TCP or TLS.
pub enum CliIo {
    Plain(TcpStream),
    Tls(monoio_rustls::ClientTlsStream<TcpStream>),
    Dead,
}

macro_rules! impl_dead_io {
    ($($variant:ident),*) => {
        $(impl $variant {
            fn is_dead(&self) -> bool { matches!(self, Self::Dead) }
        })*
    };
}
impl_dead_io!(SrvIo, CliIo);

impl AsyncReadRent for SrvIo {
    async fn read<T: IoBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            SrvIo::Plain(s) => s.read(buf).await,
            SrvIo::Tls(s) => s.read(buf).await,
            SrvIo::Dead => (Err(nc()), buf),
        }
    }
    async fn readv<T: IoVecBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            SrvIo::Plain(s) => s.readv(buf).await,
            SrvIo::Tls(s) => s.readv(buf).await,
            SrvIo::Dead => (Err(nc()), buf),
        }
    }
}

impl AsyncWriteRent for SrvIo {
    async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            SrvIo::Plain(s) => s.write(buf).await,
            SrvIo::Tls(s) => s.write(buf).await,
            SrvIo::Dead => (Err(nc()), buf),
        }
    }
    async fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> monoio::BufResult<usize, T> {
        match self {
            SrvIo::Plain(s) => s.writev(buf_vec).await,
            SrvIo::Tls(s) => s.writev(buf_vec).await,
            SrvIo::Dead => (Err(nc()), buf_vec),
        }
    }
    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SrvIo::Plain(s) => s.flush().await,
            SrvIo::Tls(s) => s.flush().await,
            SrvIo::Dead => Ok(()),
        }
    }
    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            SrvIo::Plain(s) => s.shutdown().await,
            SrvIo::Tls(s) => s.shutdown().await,
            SrvIo::Dead => Ok(()),
        }
    }
}

unsafe impl Split for SrvIo {}

impl AsyncReadRent for CliIo {
    async fn read<T: IoBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            CliIo::Plain(s) => s.read(buf).await,
            CliIo::Tls(s) => s.read(buf).await,
            CliIo::Dead => (Err(nc()), buf),
        }
    }
    async fn readv<T: IoVecBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            CliIo::Plain(s) => s.readv(buf).await,
            CliIo::Tls(s) => s.readv(buf).await,
            CliIo::Dead => (Err(nc()), buf),
        }
    }
}

impl AsyncWriteRent for CliIo {
    async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        match self {
            CliIo::Plain(s) => s.write(buf).await,
            CliIo::Tls(s) => s.write(buf).await,
            CliIo::Dead => (Err(nc()), buf),
        }
    }
    async fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> monoio::BufResult<usize, T> {
        match self {
            CliIo::Plain(s) => s.writev(buf_vec).await,
            CliIo::Tls(s) => s.writev(buf_vec).await,
            CliIo::Dead => (Err(nc()), buf_vec),
        }
    }
    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            CliIo::Plain(s) => s.flush().await,
            CliIo::Tls(s) => s.flush().await,
            CliIo::Dead => Ok(()),
        }
    }
    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            CliIo::Plain(s) => s.shutdown().await,
            CliIo::Tls(s) => s.shutdown().await,
            CliIo::Dead => Ok(()),
        }
    }
}

unsafe impl Split for CliIo {}

struct Conn<Io> {
    s: Io,
    buf: Vec<u8>,
}

impl Conn<SrvIo> {
    fn new(s: TcpStream) -> Self {
        Self { s: SrvIo::Plain(s), buf: Vec::with_capacity(BUF_CHUNK) }
    }
    fn from_tls(s: monoio_rustls::ServerTlsStream<TcpStream>) -> Self {
        Self { s: SrvIo::Tls(s), buf: Vec::with_capacity(BUF_CHUNK) }
    }
}

impl Conn<CliIo> {
    fn new(s: TcpStream) -> Self {
        Self { s: CliIo::Plain(s), buf: Vec::with_capacity(BUF_CHUNK) }
    }
    fn from_tls(s: monoio_rustls::ClientTlsStream<TcpStream>) -> Self {
        Self { s: CliIo::Tls(s), buf: Vec::with_capacity(BUF_CHUNK) }
    }
    fn from_pool(s: CliIo) -> Self {
        Self { s, buf: Vec::with_capacity(BUF_CHUNK) }
    }
}

async fn fill<I: AsyncReadRent>(c: &mut Conn<I>) -> std::io::Result<usize> {
    if c.buf.len() == c.buf.capacity() {
        c.buf.reserve(BUF_CHUNK);
    }
    let taken = std::mem::take(&mut c.buf);
    let (r, b) = c.s.read(taken).await;
    c.buf = b;
    r
}

async fn send<I: AsyncWriteRent>(s: &mut I, data: Vec<u8>) -> std::io::Result<()> {
    let (r, _) = s.write_all(data).await;
    r.map(|_| ())
}

async fn connect_up(
    addr: SocketAddr,
    tls: Option<&Arc<MonoConnector>>,
    server_name: &str,
) -> std::io::Result<Conn<CliIo>> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    match tls {
        None => Ok(Conn::<CliIo>::new(tcp)),
        Some(c) => {
            let name =
                rustls::pki_types::ServerName::try_from(server_name.to_string())
                    .map_err(|e| io_err(&e.to_string()))?;
            let s = c.connect(name, tcp).await.map_err(|e| io_err(&e.to_string()))?;
            Ok(Conn::<CliIo>::from_tls(s))
        }
    }
}

fn io_err(m: &str) -> std::io::Error {
    std::io::Error::other(m.to_string())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

// ---------- request parsing ----------

#[derive(Default)]
struct ReqHead {
    method: Vec<u8>,
    path: Vec<u8>,
    v10: bool,
    client_keep: bool,
    content_length: Option<u64>,
    chunked: bool,
    expects_continue: bool,
    upgrade: bool,
    hdrs: Vec<(Vec<u8>, Vec<u8>)>, // names lowercased
}

fn parse_req(req: &httparse::Request<'_, '_>) -> ReqHead {
    let mut out = ReqHead {
        method: req.method.unwrap_or("GET").as_bytes().to_vec(),
        path: req.path.unwrap_or("/").as_bytes().to_vec(),
        v10: req.version == Some(0),
        ..Default::default()
    };
    out.client_keep = !out.v10;
    for h in req.headers.iter() {
        let name = h.name.as_bytes();
        let val = h.value.to_vec();
        if name.eq_ignore_ascii_case(b"content-length") {
            out.content_length = std::str::from_utf8(&val)
                .ok()
                .and_then(|s| s.trim().parse().ok());
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let low = val.to_ascii_lowercase();
            if low.windows(7).any(|w| w == b"chunked") {
                out.chunked = true;
            }
        } else if name.eq_ignore_ascii_case(b"connection") {
            let low = val.to_ascii_lowercase();
            if low.windows(5).any(|w| w == b"close") {
                out.client_keep = false;
            } else if low.windows(9).any(|w| w == b"keep-alive") {
                out.client_keep = true;
            }
        } else if name.eq_ignore_ascii_case(b"expect") {
            if val.to_ascii_lowercase().windows(13).any(|w| w == b"100-continue") {
                out.expects_continue = true;
            }
        } else if name.eq_ignore_ascii_case(b"upgrade") && !val.is_empty() {
            out.upgrade = true;
        }
        out.hdrs.push((name.to_ascii_lowercase(), val));
    }
    out
}

async fn read_request<I: AsyncReadRent>(c: &mut Conn<I>, head_timeout: std::time::Duration) -> std::io::Result<Option<ReqHead>> {
    let read_one = async {
        loop {
            let mut hdrs = [httparse::EMPTY_HEADER; 128];
            let mut req = httparse::Request::new(&mut hdrs);
            match req.parse(&c.buf).map_err(|e| io_err(&e.to_string()))? {
                httparse::Status::Complete(n) => {
                    let head = parse_req(&req);
                    c.buf.drain(..n);
                    return Ok(Some(head));
                }
                httparse::Status::Partial => {
                    if c.buf.len() > MAX_HEAD {
                        return Err(io_err("request head too large"));
                    }
                    let n = fill(c).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                }
            }
        }
    };
    match monoio::time::timeout(head_timeout, read_one).await {
        Ok(res) => res,
        Err(_) => Err(io_err("header read timeout")),
    }
}

// ---------- headers ----------

const STRIP_REQ: &[&[u8]] = &[
    b"host",
    b"connection",
    b"keep-alive",
    b"upgrade",
    b"proxy-connection",
    b"te",
    b"trailer",
];

const STRIP_RESP: &[&[u8]] = &[
    b"connection",
    b"keep-alive",
    b"upgrade",
    b"proxy-connection",
    b"te",
    b"trailer",
];

fn build_upstream_head(req: &ReqHead, host_authority: &str, xff: &str) -> Vec<u8> {
    // Upgrades keep Connection/Upgrade headers verbatim.
    let preserve_hop = req.upgrade;
    let mut o = Vec::with_capacity(192 + req.hdrs.len() * 24);
    o.extend_from_slice(&req.method);
    o.push(b' ');
    o.extend_from_slice(&req.path);
    o.extend_from_slice(b" HTTP/1.1\r\n");
    for (n, v) in &req.hdrs {
        if n == b"x-forwarded-for" {
            continue;
        }
        let is_hop = STRIP_REQ.iter().any(|s| n == *s);
        let keep_for_upgrade = req.upgrade && (n == b"connection" || n == b"upgrade");
        if is_hop && !keep_for_upgrade {
            continue;
        }
        o.extend_from_slice(n);
        o.extend_from_slice(b": ");
        o.extend_from_slice(v);
        o.extend_from_slice(b"\r\n");
    }
    o.extend_from_slice(b"host: ");
    o.extend_from_slice(host_authority.as_bytes());
    o.extend_from_slice(b"\r\nx-forwarded-for: ");
    o.extend_from_slice(xff.as_bytes());
    o.extend_from_slice(b"\r\n\r\n");
    o
}

async fn write_error<I: AsyncWriteRent>(down: &mut Conn<I>, code: u16, msg: &'static str) -> std::io::Result<()> {
    let body = format!("{msg}\n");
    let head = format!(
        "HTTP/1.1 {code} proxy-error\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    send(&mut down.s, head).await
}

// ---------- body relaying ----------

async fn relay_exact<A: AsyncReadRent, B: AsyncWriteRent>(src: &mut Conn<A>, dst: &mut Conn<B>, mut n: u64) -> std::io::Result<()> {
    while n > 0 {
        if src.buf.is_empty() {
            let r = fill(src).await?;
            if r == 0 {
                return Err(io_err("unexpected eof in body"));
            }
        }
        let take = src.buf.len().min(n as usize);
        send(&mut dst.s, src.buf[..take].to_vec()).await?;
        src.buf.drain(..take);
        n -= take as u64;
    }
    Ok(())
}

async fn relay_chunked<A: AsyncReadRent, B: AsyncWriteRent>(src: &mut Conn<A>, dst: &mut Conn<B>) -> std::io::Result<()> {
    loop {
        // size line
        let line_end = loop {
            if let Some(p) = find(&src.buf, b"\r\n") {
                break p;
            }
            let r = fill(src).await?;
            if r == 0 {
                return Err(io_err("eof in chunk size"));
            }
            if src.buf.len() > 16384 {
                return Err(io_err("chunk size line too long"));
            }
        };
        let line = &src.buf[..line_end];
        let hex_part = match line.iter().position(|&b| b == b';') {
            Some(p) => &line[..p],
            None => line,
        };
        let s: u64 = std::str::from_utf8(hex_part)
            .map_err(|_| io_err("bad chunk size"))?
            .trim()
            .parse()
            .map_err(|_| io_err("bad chunk size"))?;
        src.buf.drain(..line_end + 2);
        send(&mut dst.s, format!("{s:x}\r\n").into_bytes()).await?;
        if s == 0 {
            // consume trailers until blank line, then emit terminator CRLF
            loop {
                if let Some(p) = find(&src.buf, b"\r\n") {
                    let empty = p == 0;
                    src.buf.drain(..p + 2);
                    if empty {
                        break;
                    }
                } else {
                    let r = fill(src).await?;
                    if r == 0 {
                        return Err(io_err("eof in trailers"));
                    }
                }
            }
            send(&mut dst.s, b"\r\n".to_vec()).await?;
            return Ok(());
        }
        relay_exact(src, dst, s).await?;
        while src.buf.len() < 2 {
            let r = fill(src).await?;
            if r == 0 {
                return Err(io_err("eof after chunk"));
            }
        }
        if &src.buf[..2] != b"\r\n" {
            return Err(io_err("missing chunk crlf"));
        }
        src.buf.drain(..2);
        send(&mut dst.s, b"\r\n".to_vec()).await?;
    }
}

enum Body {
    None,
    Len(u64),
    Chunked,
    TillEof,
}

// ---------- forwarding ----------

async fn forward_once(
    sh: &Rc<Shared>,
    req: &ReqHead,
    remote_ip: &str,
    down: &mut Conn<SrvIo>,
) -> std::io::Result<bool> {
    let snap = sh.snap.load_full();
    let shard = &snap.registry.shards[sh.shard_idx];
    let t0 = Instant::now();
    shard.requests.fetch_add(1, Relaxed);
    shard.in_flight.fetch_add(1, Relaxed);
    let res = forward_inner(&snap, sh, req, remote_ip, down).await;
    shard.in_flight.fetch_sub(1, Relaxed);
    match res {
        Ok(keep) => {
            shard.record_latency(t0.elapsed().as_micros() as u64);
            Ok(keep)
        }
        Err(e) => {
            shard.errors.fetch_add(1, Relaxed);
            Err(e)
        }
    }
}

async fn forward_inner(
    snap: &Arc<hyo::core::Snapshot>,
    sh: &Rc<Shared>,
    req: &ReqHead,
    remote_ip: &str,
    down: &mut Conn<SrvIo>,
) -> std::io::Result<bool> {
    let path = std::str::from_utf8(&req.path).unwrap_or("/");
    let Some(up) = snap.core.router.match_path(path) else {
        write_error(down, 404, "no route").await?;
        return Ok(true);
    };
    let shard = &snap.registry.shards[sh.shard_idx];
    let actives = &shard.host_active[up.idx];
    let Some(host_idx) = sh.lb.pick(up, actives) else {
        write_error(down, 503, "no healthy upstream host").await?;
        return Ok(true);
    };
    let host = up.hosts[host_idx].clone();
    actives[host_idx].fetch_add(1, Relaxed);
    shard.host_requests[up.idx][host_idx].fetch_add(1, Relaxed);

    let outcome = exchange(sh, req, remote_ip, up, &host, down).await;
    actives[host_idx].fetch_sub(1, Relaxed);

    match outcome {
        Ok(keep) => {
            host.mark_success();
            Ok(keep)
        }
        Err(e) => {
            host.mark_failure();
            host.errors.fetch_add(1, Relaxed);
            Err(e)
        }
    }
}

async fn exchange(
    sh: &Rc<Shared>,
    req: &ReqHead,
    remote_ip: &str,
    up: &Arc<hyo::lb::Upstream>,
    host: &std::sync::Arc<Host>,
    down: &mut Conn<SrvIo>,
) -> std::io::Result<bool> {
    let has_body = req.content_length.is_some() || req.chunked;
    let idempotent = matches!(&req.method[..], b"GET" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"TRACE");
    let attempts = if !has_body && idempotent { 1 + up.retries as usize } else { 1 };

    let xff_in = req
        .hdrs
        .iter()
        .find(|(n, _)| n == b"x-forwarded-for")
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
    let xff = match xff_in {
        Some(prev) => format!("{prev}, {remote_ip}"),
        None => remote_ip.to_string(),
    };
    let head = build_upstream_head(req, host.authority.as_str(), &xff);
    let req_upgrade = is_upgrade(req);

    let tls = sh.client_tls(up.idx);
    let mut uc = match sh.take_idle(host.addr) {
        Some(s) => Conn::from_pool(s),
        None => connect_up(host.addr, tls.as_ref(), host.authority.host()).await?,
    };

    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match run_exchange(sh, req, &head, host, down, &mut uc).await {
            Ok((keep_down, reuse_up)) => {
                if reuse_up {
                    let Conn { s, buf: _ } = uc; // destructure moves stream out
                    sh.put_idle(host.addr, s);
                }
                return Ok(keep_down);
            }
            Err(e) => {
                // A pooled conn may have died since last use; retry on a fresh
                // connection when replay is safe (no request body).
                if !has_body && idempotent && attempt < attempts {
                    uc = connect_up(host.addr, tls.as_ref(), host.authority.host()).await?;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

/// Returns (downstream_keep_alive, upstream_reusable).
async fn run_exchange(
    sh: &Rc<Shared>,
    req: &ReqHead,
    head: &[u8],
    host: &std::sync::Arc<Host>,
    down: &mut Conn<SrvIo>,
    uc: &mut Conn<CliIo>,
) -> std::io::Result<(bool, bool)> {
    // --- request side ---
    send(&mut uc.s, head.to_vec()).await?;
    if let Some(clen) = req.content_length {
        relay_exact(down, uc, clen).await?;
    } else if req.chunked {
        relay_chunked(down, uc).await?;
    }

    // --- response head ---
    enum Parsed {
        Partial,
        Done {
            head_len: usize,
            out: Vec<u8>,
            body: Body,
            resp_close: bool,
            switching: bool,
        },
    }
    let (head_len, mut out, body, resp_close, switching) = loop {
        let action = {
            let mut hdrs = [httparse::EMPTY_HEADER; 128];
            let mut resp = httparse::Response::new(&mut hdrs);
            match resp.parse(&uc.buf).map_err(|e| io_err(&e.to_string()))? {
                httparse::Status::Partial => Parsed::Partial,
                httparse::Status::Complete(head_len) => {
                    let code = resp.code.unwrap_or(502) as u16;
                    host.note_status(code);
                    let reason = resp.reason.unwrap_or("").as_bytes().to_vec();

                    let mut out = Vec::with_capacity(head_len + 64);
                    out.extend_from_slice(format!("HTTP/1.1 {code} ").as_bytes());
                    out.extend_from_slice(&reason);
                    out.extend_from_slice(b"\r\n");

                    if code == 101 && req.upgrade {
                        // 101 Switching Protocols: pass the head through verbatim.
                        for h in resp.headers {
                            out.extend_from_slice(h.name.as_bytes());
                            out.extend_from_slice(b": ");
                            out.extend_from_slice(h.value);
                            out.extend_from_slice(b"\r\n");
                        }
                        Parsed::Done { head_len, out, body: Body::None, resp_close: true, switching: true }
                    } else {
                        let mut content_length: Option<u64> = None;
                        let mut chunked = false;
                        let mut resp_close = false;
                        for h in resp.headers {
                            let name = h.name.as_bytes();
                            let val = h.value;
                            if STRIP_RESP.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                                if name.eq_ignore_ascii_case(b"connection")
                                    && val.to_ascii_lowercase().windows(5).any(|w| w == b"close")
                                {
                                    resp_close = true;
                                }
                                continue;
                            }
                            if name.eq_ignore_ascii_case(b"content-length") {
                                content_length = std::str::from_utf8(val)
                                    .ok()
                                    .and_then(|s| s.trim().parse().ok());
                            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                                let low = val.to_ascii_lowercase();
                                if low.windows(7).any(|w| w == b"chunked") {
                                    chunked = true;
                                }
                            }
                            out.extend_from_slice(name);
                            out.extend_from_slice(b": ");
                            out.extend_from_slice(val);
                            out.extend_from_slice(b"\r\n");
                        }

                        let is_head = req.method.eq_ignore_ascii_case(b"head");
                        let body = if code == 204 || code == 304 || is_head {
                            Body::None
                        } else if chunked {
                            Body::Chunked
                        } else if let Some(l) = content_length {
                            Body::Len(l)
                        } else {
                            Body::TillEof
                        };
                        Parsed::Done { head_len, out, body, resp_close, switching: false }
                    }
                }
            }
        };
        match action {
            Parsed::Partial => {
                if uc.buf.len() > MAX_HEAD {
                    return Err(io_err("response head too large"));
                }
                let r = fill(uc).await?;
                if r == 0 {
                    return Err(io_err("eof before response head"));
                }
            }
            Parsed::Done { head_len, out, body, resp_close, switching } => {
                uc.buf.drain(..head_len);
                break (head_len, out, body, resp_close, switching)
            }
        }
    };

    if switching {
        send(&mut down.s, out).await?;
        // Raw duplex pump until either side closes (websocket tunnel).
        let ds = std::mem::replace(&mut down.s, SrvIo::Dead);
        let us = std::mem::replace(&mut uc.s, CliIo::Dead);
        pump_duplex(ds, us).await;
        return Ok((false, false));
    }

    let force_close = matches!(body, Body::TillEof) || resp_close;
    let keep_down = req.client_keep && !force_close;
    out.extend_from_slice(
        if keep_down {
            b"connection: keep-alive\r\n" as &[u8]
        } else {
            b"connection: close\r\n"
        },
    );
    out.extend_from_slice(b"\r\n");
    send(&mut down.s, out).await?;

    match body {
        Body::None => {}
        Body::Len(l) => relay_exact(uc, down, l).await?,
        Body::Chunked => relay_chunked(uc, down).await?,
        Body::TillEof => loop {
            if !uc.buf.is_empty() {
                send(&mut down.s, std::mem::take(&mut uc.buf)).await?;
            } else {
                let r = fill(uc).await?;
                if r == 0 {
                    break;
                }
            }
        },
    }

    let reuse_up = !force_close && uc.buf.is_empty();
    let _ = sh;
    Ok((keep_down, reuse_up))
}

fn is_upgrade(req: &ReqHead) -> bool {
    req.hdrs.iter().any(|(n, v)| n == b"upgrade" && !v.is_empty())
        && req.hdrs.iter().any(|(n, v)| {
            n == b"connection"
                && v.to_ascii_lowercase().windows(7).any(|w| w == b"upgrade")
        })
}

/// Bidirectional raw copy (websocket/upgrade tunnel). Runs both directions as
/// thread-local tasks; returns when either side closes.
async fn pump_duplex(down: SrvIo, up: CliIo) {
    let (mut down_r, mut down_w) = down.into_split();
    let (mut up_r, mut up_w) = up.into_split();

    let c2u = monoio::spawn(async move {
        let mut buf = Vec::with_capacity(BUF_CHUNK);
        loop {
            let (r, b) = down_r.read(std::mem::take(&mut buf)).await;
            buf = b;
            let n = r.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.truncate(n);
            let (wr, b2) = up_w.write_all(buf).await;
            buf = b2;
            if wr.is_err() {
                break;
            }
            buf.clear();
        }
    });
    let u2c = monoio::spawn(async move {
        let mut buf = Vec::with_capacity(BUF_CHUNK);
        loop {
            let (r, b) = up_r.read(std::mem::take(&mut buf)).await;
            buf = b;
            let n = r.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.truncate(n);
            let (wr, b2) = down_w.write_all(buf).await;
            buf = b2;
            if wr.is_err() {
                break;
            }
            buf.clear();
        }
    });
    c2u.await;
    let _ = u2c; // finishes once the other side closes
}

// ---------- accept / serve ----------

pub async fn accept_loop(listener: monoio::net::TcpListener, shared: Rc<Shared>) {
    loop {
        let accepted = monoio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(_) => continue,
            },
            _ = monoio::time::sleep(std::time::Duration::from_millis(200)) => {
                if shared.shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };
        let (s, peer) = accepted;
        let _ = s.set_nodelay(true);
        let sh = shared.clone();
        monoio::spawn(async move {
            let conn = {
                let view = sh.tls_view();
                match &view.server {
                    Some(sc) => {
                        let acceptor = MonoAcceptor::from(sc.clone());
                        match acceptor.accept(s).await {
                            Ok(t) => Conn::<SrvIo>::from_tls(t),
                            Err(e) => {
                                tracing::debug!(target: "hyo", "tls handshake failed: {e}");
                                return;
                            }
                        }
                    }
                    None => Conn::<SrvIo>::new(s),
                }
            };
            let _ = serve_client(sh, conn, peer).await;
        });
    }
}

async fn serve_client(sh: Rc<Shared>, mut down: Conn<SrvIo>, peer: SocketAddr) -> std::io::Result<()> {
    let ip = peer.ip().to_string();
    let (head_to, max_body) = {
        let snap = sh.snap.load();
        (snap.core.header_read_timeout, snap.core.max_body_bytes)
    };
    loop {
        let Some(req) = read_request(&mut down, head_to).await? else {
            return Ok(());
        };
        if req.content_length.is_some_and(|cl| cl > max_body) {
            write_error(&mut down, 413, "request body too large").await?;
            // body unread: connection state is desynced, close it
            return Ok(());
        }
        if req.expects_continue {
            send(&mut down.s, b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()).await?;
        }
        let keep = forward_once(&sh, &req, &ip, &mut down)
            .await
            .unwrap_or(false);
        if !keep {
            return Ok(());
        }
    }
}












