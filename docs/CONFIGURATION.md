# Configuration

Full example with every section. Defaults in parentheses.

## listeners

```toml
[listeners.http]
addr  = "0.0.0.0:8080"      # TCP: HTTP/1.1 + h2 (ALPN when TLS)
http2_only = false          # h2 prior knowledge, no TLS
http3 = false               # QUIC/h3 on the same port (needs TLS or [acme])

# Static certificates (skip when using [acme]):
tls = { cert = "cert.pem", key = "key.pem" }

[[listeners.sni]]           # L4 TLS passthrough router
addr = "0.0.0.0:8443"
default = "10.0.0.9:443"    # optional fallback target
[[listeners.sni.routes]]
name   = "web.example.com"  # exact match or "*.example.com"
target = "10.0.0.5:443"

[[listeners.udp]]           # raw UDP session relay
addr              = "0.0.0.0:51820"
target            = "10.0.0.6:51820"
idle_timeout_secs = 60
```

## admin

```toml
[admin]
addr  = "127.0.0.1:9999"
token = ""                  # Bearer token for /stats /metrics /reload; empty = open
```

Endpoints: `GET /stats`, `GET /upstreams`, `GET /metrics` (Prometheus),
`POST /reload`, `GET /healthz` (no auth).

## global

```toml
[global]
workers                = 0        # 0 = one thread per core
pool_max_idle          = 512      # idle conns per upstream host, per worker
pool_idle_timeout_secs = 90
passive_cooldown_secs  = 5        # host skip window after a failure
request_timeout_ms     = 30000    # "null" disables
header_read_timeout_ms = 10000    # slowloris guard
max_body_bytes         = 33554432
max_conns              = 200000
access_log             = true
log_format             = "text"   # or "json"
request_id             = true     # generate/propagate x-request-id
trusted_proxies        = ["10.0.0.0/8"]  # IPv4 CIDRs; XFF from these is trusted
```

## acme

Automatic Let's Encrypt (TLS-ALPN-01). Overrides `listeners.http.tls`.

```toml
[acme]
email       = "you@example.com"
domains     = ["edge.example.com"]
staging     = false                 # true -> LE staging endpoint
storage_dir = "data/acme"
directory_url = ""                  # optional: private CA / pebble
```

Certificates renew at day 60 and hot-swap into both the TCP-TLS and HTTP/3
frontends without a restart.

## tunnel

Authenticated CONNECT ingress on regular listeners.

```toml
[tunnel]
enabled = true
token   = "long-random-string"
```

Clients: `curl -x http://hyo:8080 --proxy-header "Proxy-Authorization: Bearer <token>" https://target/`

## upstreams & routes

```toml
[[upstreams]]
name         = "app"
hosts        = ["127.0.0.1:3000"]  # ip:port or hostname:port (DNS at start)
strategy     = "least_conn"        # or "round_robin"
protocol     = "http1"             # or "h2"
tls          = false               # TLS to upstream (system roots)
ca_cert      = ""                  # optional custom CA pem
retries      = 1                   # idempotent bodyless requests only
breaker_5xx  = 5                   # consecutive 5xx -> eject to cooldown
health_check = { path = "/healthz", interval_secs = 5, timeout_ms = 2000 }

[[routes]]
path     = "/api"     # longest prefix wins
upstream = "app"
```

## reload & upgrade

* `kill -HUP <pid>` or `curl -X POST /admin/reload` — routes, upstreams,
  limits and TLS certs apply live.
* Binary upgrade: start the new version with the same config; it takes over
  all listening sockets automatically and the old process drains.

