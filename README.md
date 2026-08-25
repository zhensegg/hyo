<div align="center">

# hyo

**An extremely fast edge proxy & L4 gateway in Rust.**

HTTP/1.1 · HTTP/2 · HTTP/3 · TLS+ACME · SNI router · UDP relay · CONNECT tunnels

*One tiny config. Zero-downtime everything.*

</div>

---

## Why hyo

Most proxies make you choose between speed and features. hyo doesn't.

- **Thread-per-core to the bone.** Every worker owns its cores, its connection pools,
  its stats shards. No shared-nothing tax, no lock storms at 500k RPS.
- **io_uring data path** (`hyo-uring` build): a hand-written HTTP/1.1 codec over
  [monoio] — syscalls amortized, wakeups minimal.
- **VPN-ready by design**: raw TCP passthrough by SNI, UDP session relay, and an
  authenticated CONNECT tunnel — WireGuard, trojan-style setups and friends live
  behind the same port as your web traffic.
- **Boring ops, on purpose**: hot config reload, ACME auto-TLS, zero-downtime binary
  upgrades via fd handover, Prometheus metrics out of the box.

[monoio]: https://github.com/bytedance/monoio

## Performance

Same machine, wrk on loopback, static upstreams — everything fighting for the same
cores (worst case for a proxy):

| build              | req/s        | notes                          |
|--------------------|--------------|--------------------------------|
| `hyo` (tokio/hyper)| ~480–750 k   | HTTP/1.1 keep-alive, h2 ready  |
| `hyo-uring`        | **~660–780 k** | custom h1 codec over io_uring |

> Numbers from a WSL2 laptop where wrk *and* two upstreams eat half the CPU.
> On dedicated hardware with a separate load generator, expect more — the proxy
> itself is not the bottleneck. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Killer features

| | |
|---|---|
| **SNI router** | TLS passthrough by hostname — route by name without decrypting |
| **UDP relay** | session-based relay; point WireGuard at hyo and forget about it |
| **CONNECT tunnels** | token-authenticated raw-TCP ingress for anything |
| **ACME auto-TLS** | Let's Encrypt issuance + renewal, shared by TCP and QUIC |
| **Hot reload & hot upgrade** | config without restart; binaries without dropped connections |
| **Prometheus built-in** | latency histograms per request, per-host gauges |

## Quick start

```bash
git clone https://github.com/haataru/hyo && cd hyo
docker compose up -d --build
curl http://localhost:8080/api/x          # -> routed to an upstream
curl http://localhost:9999/metrics        # -> Prometheus
```

A whole edge setup — HTTP/1–3 + ACME + a WireGuard relay — is ~25 lines of TOML:

```toml
[listeners.http]
addr  = "0.0.0.0:443"
http3 = true

[acme]
email   = "you@example.com"
domains = ["edge.example.com"]

[[listeners.sni]]
addr = "0.0.0.0:8443"
[[listeners.sni.routes]]
name   = "*.tun.example.com"
target = "10.0.0.5:1194"

[[listeners.udp]]
addr   = "0.0.0.0:51820"
target = "10.0.0.6:51820"

[[upstreams]]
name  = "app"
hosts = ["127.0.0.1:3000"]

[[routes]]
path     = "/"
upstream = "app"
```

Reload it live with `POST /reload` or `kill -HUP`. Upgrade the binary without
dropping sockets: start the new version next to the old one — listeners are
handed over automatically.

## Docs

| doc | contents |
|---|---|
| [Configuration](docs/CONFIGURATION.md) | every section, every knob |
| [Tunnels & VPN](docs/TUNNELS_VPN.md) | SNI router, UDP relay, CONNECT, recipes |
| [Architecture](docs/ARCHITECTURE.md) | thread-per-core, pools, sharded stats, io_uring |
| [Benchmarks](docs/BENCHMARKS.md) | methodology, numbers, how to reproduce |

## Status

Experimental, moving fast. The tokio/hyper path is the battle-tested default;
the io_uring path is where the sharp edges are. Fuzzing and a public CI are next.

## License

See [LICENSE](LICENSE).

