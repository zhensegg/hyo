# Tunnels & VPN

hyo is not just an HTTP proxy. Three primitives turn it into a general
edge gateway — all coexisting on one box, one config.

## 1. SNI router (TLS passthrough)

Terminate nothing. Read the ClientHello, look at the hostname, splice the
socket to the real destination. Perfect for putting TLS services behind port
443 without giving the proxy your private keys.

```toml
[[listeners.sni]]
addr = "0.0.0.0:443"
default = "waf:8443"                 # unknown names go here (optional)
[[listeners.sni.routes]]
name   = "web.example.com"
target = "web-internal:443"
[[listeners.sni.routes]]
name   = "*.tun.example.com"        # wildcard suffix
target = "wg-tls:1194"
```

Routes are re-read on every hot reload.

## 2. UDP relay

Session-based relay with per-client upstream sockets and idle expiry.
This is what WireGuard needs: roaming clients just create a new session.

```toml
[[listeners.udp]]
addr              = "0.0.0.0:51820"
target            = "wg-internal:51820"
idle_timeout_secs = 60
```

Run HTTP/3 + web + WireGuard on the same edge box; only the ports differ.

## 3. CONNECT tunnel

Token-authenticated raw-TCP ingress over regular HTTP listeners. Any client
that speaks CONNECT can punch through: `ssh -o ProxyCommand`, gost-style tools,
custom agents behind CDNs.

```toml
[tunnel]
enabled = true
token   = "use-a-long-random-string"
```

```bash
curl -x http://edge.example.com:443 \
     --proxy-header "Proxy-Authorization: Bearer <token>" \
     https://internal-service/
```

The proxy answers `200`, then becomes a transparent byte pipe.

## Recipe: web + WireGuard on one host

```toml
[listeners.http]
addr  = "0.0.0.0:443"
http3 = true
[acme]
email   = "you@example.com"
domains = ["edge.example.com"]

[[listeners.udp]]
addr   = "0.0.0.0:51820"      # WireGuard UDP, same public IP
target = "10.0.0.6:51820"

[[upstreams]]
name  = "app"
hosts = ["127.0.0.1:3000"]
[[routes]]
path = "/"
upstream = "app"
```

One A-record, one certificate, one process — HTTPS, HTTP/3 and WireGuard.
