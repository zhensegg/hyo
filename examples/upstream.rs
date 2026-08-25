//! Minimal upstream echo server for testing hyo.
//!
//! Usage: cargo run --example upstream -- [--h2] 127.0.0.1:9001 up1

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::Service;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

type DynBody = BoxBody<Bytes, hyper::Error>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut addr = "127.0.0.1:9001".to_string();
    let mut id = addr.clone();
    let mut h2 = false;
    let mut addr_set = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--h2" => h2 = true,
            _ => {
                if !addr_set {
                    addr = a;
                    addr_set = true;
                } else {
                    id = a;
                }
            }
        }
    }
    let listener = TcpListener::bind(&addr).await?;
    eprintln!("[upstream {id}] listening on http://{addr} (h2: {h2})");
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let id = id.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = Svc { id };
            if h2 {
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .http2_only()
                    .serve_connection(io, svc)
                    .await;
            } else {
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            }
        });
    }
}

struct Svc {
    id: String,
}

impl Service<Request<Incoming>> for Svc {
    type Response = Response<DynBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        let id = self.id.clone();
        Box::pin(async move {
            let body = format!(
                "{{\"id\":\"{id}\",\"method\":\"{}\",\"path\":\"{}\"}}\n",
                req.method(),
                req.uri().path()
            )
            .into_bytes();
            let body = Full::new(Bytes::from(body))
                .map_err(|never: Infallible| match never {})
                .boxed();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(body)
                .unwrap())
        })
    }
}