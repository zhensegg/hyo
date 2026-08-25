use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes; use http_body_util::BodyExt; use hyper::body::Body;
use hyper::client::conn::http1;
use hyper::client::conn::http2;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::Protocol;

pub type AnyBody = http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>;

type H1Tx = http1::SendRequest<AnyBody>;
type H2Tx = http2::SendRequest<AnyBody>;

/// Client-side socket: plain TCP or TLS (tokio-rustls).
pub enum UpStream {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl AsyncRead for UpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_upstream(
    addr: SocketAddr,
    tls: Option<&Arc<TlsConnector>>,
    server_name: &str,
) -> Result<UpStream, ConnError> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    match tls {
        None => Ok(UpStream::Plain(tcp)),
        Some(connector) => {
            let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let s = connector.connect(name, tcp).await?;
            Ok(UpStream::Tls(s))
        }
    }
}

#[derive(Debug)]
pub enum ConnError {
    Io(std::io::Error),
    Hyper(hyper::Error),
    Exhausted,
}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> Self {
        ConnError::Io(e)
    }
}

impl From<hyper::Error> for ConnError {
    fn from(e: hyper::Error) -> Self {
        ConnError::Hyper(e)
    }
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnError::Io(e) => write!(f, "io: {e}"),
            ConnError::Hyper(e) => write!(f, "hyper: {e}"),
            ConnError::Exhausted => write!(f, "connection attempts exhausted"),
        }
    }
}

struct Idle {
    tx: H1Tx,
    pushed_at: Instant,
}

#[derive(Default)]
struct HostPool {
    h1: std::collections::VecDeque<Idle>,
    h2: Option<H2Tx>,
}

/// Per-worker connection pool. Never shared across threads.
pub struct Pool {
    max_idle: usize,
    idle_timeout: Duration,
    hosts: HashMap<SocketAddr, HostPool>,
}

impl Pool {
    pub fn new(max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            max_idle,
            idle_timeout,
            hosts: HashMap::new(),
        }
    }

    async fn connect_h1(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
    ) -> Result<H1Tx, ConnError> {
        let s = connect_upstream(addr, tls, server_name).await?;
        let (tx, conn): (H1Tx, _) = http1::handshake(TokioIo::new(s)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(tx)
    }

    async fn connect_h2(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
    ) -> Result<H2Tx, ConnError> {
        let s = connect_upstream(addr, tls, server_name).await?;
        let (tx, conn): (H2Tx, _) = http2::handshake(TokioExecutor::new(), TokioIo::new(s)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(tx)
    }

    pub async fn request(
        &mut self,
        addr: SocketAddr,
        protocol: Protocol,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<AnyBody>,
    ) -> Result<Response<AnyBody>, ConnError> {
        match protocol {
            Protocol::Http1 => self.h1_request(addr, tls, server_name, req).await,
            Protocol::Http2 => self.h2_request(addr, tls, server_name, req).await,
        }
    }

    fn take_idle(&mut self, addr: SocketAddr) -> Option<Idle> {
        let hp = self.hosts.get_mut(&addr)?;
        while let Some(idle) = hp.h1.back() {
            if idle.pushed_at.elapsed() > self.idle_timeout {
                hp.h1.pop_back();
            } else {
                break;
            }
        }
        hp.h1.pop_back()
    }

    fn push_idle(&mut self, addr: SocketAddr, tx: H1Tx) {
        let hp = self.hosts.entry(addr).or_default();
        if hp.h1.len() >= self.max_idle {
            return; // over limit: dropping tx closes the conn
        }
        hp.h1.push_back(Idle { tx, pushed_at: Instant::now() });
    }

    /// Reuse gate: a pooled tx becomes usable again once its previous response
    /// body is fully drained; `ready()` errors evict dead conns.
    async fn h1_request(
        &mut self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<AnyBody>,
    ) -> Result<Response<AnyBody>, ConnError> {
        for _attempt in 0..2 {
            let mut tx = match self.take_idle(addr) {
                Some(mut idle) => match idle.tx.ready().await {
                    Ok(()) => idle.tx,
                    Err(_) => continue, // dead pooled conn, retry (req untouched)
                },
                None => self.connect_h1(addr, tls, server_name).await?,
            };
            match tx.send_request(req).await {
                Ok(resp) => {
                    // Reusable once this body drains; next user gates on ready().
                    self.push_idle(addr, tx);
                    return Ok(resp.map(|b| b.boxed_unsync()));
                }
                Err(_) => {
                    // conn broken mid-send: request is consumed, caller decides on retry
                    return Err(ConnError::Exhausted);
                }
            }
        }
        Err(ConnError::Exhausted)
    }

    fn take_h2(&mut self, addr: SocketAddr) -> Option<H2Tx> {
        self.hosts.get_mut(&addr)?.h2.take()
    }

    fn put_h2(&mut self, addr: SocketAddr, tx: H2Tx) {
        self.hosts.entry(addr).or_default().h2 = Some(tx);
    }

    async fn h2_request(
        &mut self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<AnyBody>,
    ) -> Result<Response<AnyBody>, ConnError> {
        for _attempt in 0..2 {
            let mut tx = match self.take_h2(addr) {
                Some(tx) => tx,
                None => match self.connect_h2(addr, tls, server_name).await {
                    Ok(t) => t,
                    Err(e) => return Err(e),
                },
            };
            if tx.ready().await.is_err() {
                continue; // dead mux conn, reconnect
            }
            match tx.send_request(req).await {
                Ok(resp) => {
                    self.put_h2(addr, tx);
                    return Ok(resp.map(|b| b.boxed_unsync()));
                }
                Err(_) => {
                    drop(tx);
                    return Err(ConnError::Exhausted);
                }
            }
        }
        Err(ConnError::Exhausted)
    }
}

