//! HTTP/3 (QUIC) frontend: accepts h3 connections and feeds requests into the
//! same shared pipeline as the TCP listeners.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use h3::server::RequestStream;
use hyper::body::{Body, Frame};
use hyper::{Request, Response};
use tokio::sync::watch;

use crate::core::SharedSnap;
use crate::worker::{BoxError, DynBody, WorkerCtx};

async fn send_response_h3<S>(
    mut stream: RequestStream<S, Bytes>,
    resp: Response<DynBody>,
) -> Result<(), BoxError>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (parts, mut body) = resp.into_parts();
    let out = Response::from_parts(parts, ());
    stream.send_response(out).await?;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            stream.send_data(data).await?;
        } // trailers dropped (unsupported in v1 path)
    }
    stream.finish().await?;
    Ok(())
}

async fn handle_h3_request<S>(
    ctx: Arc<WorkerCtx>,
    remote: SocketAddr,
    req: Request<()>,
    stream: RequestStream<S, Bytes>,
) -> Result<(), BoxError>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let max_body = ctx.snap.load().core.max_body_bytes;
    let (parts, _) = req.into_parts();

    // split(): (send half, recv half)
    let (send_half, mut recv_half) = stream.split();

    // Buffer the full request body (bounded by max_body_bytes).
    let mut body_buf: Vec<u8> = Vec::new();
    loop {
        match recv_half.recv_data().await {
            Ok(Some(mut chunk)) => {
                if body_buf.len() as u64 + chunk.remaining() as u64 > max_body {
                    return Err("h3 request body exceeds max_body_bytes".into());
                }
                while chunk.has_remaining() {
                    let seg = chunk.chunk();
                    body_buf.extend_from_slice(seg);
                    chunk.advance(seg.len());
                }
            }
            Ok(None) => break,
            Err(e) => return Err(Box::new(e)),
        }
    }

    let req_in: Request<DynBody> = Request::from_parts(
        parts,
        Full::new(Bytes::from(body_buf))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );

    // Shared pipeline with the TCP path (routing, retries, breaker, access log).
    let resp = crate::worker::handle(ctx, Some(remote), req_in).await?;

    send_response_h3(send_half, resp).await
}

pub async fn run(
    addr: SocketAddr,
    snap: SharedSnap,
    ctx: Arc<WorkerCtx>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    use quinn::crypto::rustls::QuicServerConfig;

    // Clone the active TLS server config and narrow ALPN to h3.
    let snapshot = snap.load();
    let tls_front = snapshot
        .core
        .tls_server
        .as_ref()
        .ok_or("http3 requires TLS (listeners.http.tls or [acme])")?;
    let mut sc = (*tls_front.load_full()).clone();
    sc.alpn_protocols = vec![b"h3".to_vec()];
    drop(snapshot);

    let qcfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(sc)?));
    let endpoint = quinn::Endpoint::server(qcfg, addr)?;
    eprintln!("[hyo] http3 listening on udp://{addr} (h3)");
    loop {
        let incoming = tokio::select! {
            _ = shutdown.changed() => { endpoint.close(0u32.into(), b"shutdown"); break; }
            i = endpoint.accept() => match i {
                Some(i) => i,
                None => break,
            },
        };
        let remote: SocketAddr = incoming.remote_address();
        let conn = match incoming.await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "hyo", "h3 connect failed: {e}");
                continue;
            }
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let mut h3conn =
                match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(target: "hyo", "h3 handshake failed: {e}");
                        return;
                    }
                };
            loop {
                match h3conn.accept().await {
                    Ok(Some(resolver)) => {
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            match resolver.resolve_request().await {
                                Ok((req, stream)) => {
                                    if let Err(e) =
                                        handle_h3_request(ctx, remote, req, stream).await
                                    {
                                        tracing::debug!(target: "hyo", "h3 request failed: {e}");
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(target: "hyo", "h3 resolve failed: {e}");
                                }
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!(target: "hyo", "h3 accept error: {e}");
                        break;
                    }
                }
            }
        });
    }
    Ok(())
}







