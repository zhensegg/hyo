//! Static raw-socket HTTP backend: zero per-request work, for proxy ceiling benchmarks.
//! Usage: fast_upstream 0.0.0.0:9003 [id]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let addr = args.first().map(String::as_str).unwrap_or("127.0.0.1:9003");
    let resp: Vec<u8> = if std::env::var_os("TINY").is_some() {
        // minimal valid response: fewer bytes per request => higher ceiling
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec()
    } else {
        let body = "{\"id\":\"fast\",\"path\":\"/bench\"}\n";
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let resp: &'static [u8] = Box::leak(resp.into_boxed_slice());

    let listener = TcpListener::bind(addr).unwrap();
    eprintln!("[fast-upstream] listening on {addr}");
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        let _ = s.set_nodelay(true);
        let _ = thread::spawn(move || handle(s, resp));
    }
}

fn handle(mut s: TcpStream, resp: &'static [u8]) {
    let mut buf = [0u8; 16384];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                // one canned response per complete request head in the buffer
                let mut k = 0usize;
                let mut i = 0usize;
                while let Some(pos) = find(&buf[..n], i, b"\r\n\r\n") {
                    k += 1;
                    i = pos + 4;
                }
                for _ in 0..k {
                    if s.write_all(resp).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}
