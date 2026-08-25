//! Tiny UDP echo server for relay testing.
//! Usage: udp_echo 127.0.0.1:15001

use std::net::UdpSocket;

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:15001".into());
    let sock = UdpSocket::bind(&addr).expect("bind");
    eprintln!("[udp-echo] listening on {addr}");
    let mut buf = [0u8; 2048];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let _ = sock.send_to(&buf[..n], peer);
            }
            Err(_) => continue,
        }
    }
}
