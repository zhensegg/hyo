//! Hot upgrade: hand listening sockets to a new process over a unix socket.
//!
//! Protocol: the new instance is started with HYO_TAKEOVER_SOCK=<path> set;
//! it connects to the socket, writes one HELLO byte, and receives FDs in a
//! fixed order: [http workers..][admin][sni listeners..][udp relays..].
//! After the child acks (READY byte) the old process drains and exits.

#![cfg(unix)]

use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::Arc;

use passfd::FdPassingExt;
use tokio::net::TcpListener;

use crate::core::SharedSnap;

pub const HELLO: u8 = b'H';
pub const READY: u8 = b'R';

/// Deterministic takeover socket path for a given HTTP bind address.
pub fn sock_path(http_addr: &str) -> String {
    let port = http_addr.rsplit(':').next().unwrap_or("0");
    format!("/tmp/hyo-takeover-{port}")
}

/// Parent side: serve the takeover socket; on child handshake, send every
/// listener FD in canonical order, wait for READY, then signal local shutdown.
pub async fn serve_takeover(
    path: String,
    fds: Arc<Vec<RawFd>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let _ = std::fs::remove_file(&path);
    let l = tokio::net::UnixListener::bind(&path)?;
    eprintln!("[hyo] takeover socket at {path} (start new binary to upgrade)");
    loop {
        let (conn, _) = tokio::select! {
            _ = shutdown_rx.changed() => break,
            c = l.accept() => match c {
                Ok(x) => x,
                Err(_) => continue,
            },
        };
        let fds = fds.clone();
        let tx = shutdown_tx.clone();
            let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let std_stream: std::os::unix::net::UnixStream = conn.into_std().unwrap();
            let _ = std_stream.set_nonblocking(false);
            // Child announces itself first.
            let mut hello = [0u8; 1];
            use std::io::{Read as _, Write as _};
            let mut s = std_stream;
            if s.read_exact(&mut hello).is_err() || hello[0] != HELLO {
                return;
            }
            for fd in fds.iter() {
                if s.send_fd(*fd).is_err() {
                    return;
                }
            }
            let _ = s.write_all(&[READY]);
            let _ = s.flush();
            // Handoff complete: drain and exit.
            drop(rx);
            tracing::info!(target: "hyo", "hot upgrade: listeners handed over, draining");
            let _ = tx.send(true);
        });
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// Child side: connect to the old process and receive `count` raw FDs.
pub fn recv_listener_fds(path: &str, count: usize) -> std::io::Result<Vec<RawFd>> {
    use std::io::{Read as _, Write as _};
    let mut s = std::os::unix::net::UnixStream::connect(path)?;
    s.write_all(&[HELLO])?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(s.recv_fd()?);
    }
    let mut ready = [0u8; 1];
    s.read_exact(&mut ready)?;
    if ready[0] != READY {
        return Err(std::io::Error::other("takeover: no READY from parent"));
    }
    Ok(out)
}

pub fn tcp_from_fd(fd: RawFd) -> std::io::Result<std::net::TcpListener> {
    let l = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    l.set_nonblocking(true)?;
    Ok(l)
}

pub fn udp_from_fd(fd: RawFd) -> std::io::Result<std::net::UdpSocket> {
    let s = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    s.set_nonblocking(true)?;
    Ok(s)
}

pub fn fd_of_tcp(l: &std::net::TcpListener) -> RawFd {
    l.as_raw_fd()
}

pub fn fd_of_udp(s: &std::net::UdpSocket) -> RawFd {
    s.as_raw_fd()
}





