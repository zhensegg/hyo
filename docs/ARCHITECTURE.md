# Architecture

hyo is a **thread-per-core** edge proxy. Each worker thread owns a slice of
everything: its own accept loop, its own upstream connection pools, its own
load-balancer state and its own statistics shard. Cross-thread sharing is
reduced to rare, read-mostly atomics (host health), so there is no cache-line
ping-pong on the hot path.

## Two engines

| engine | runtime | role |
|---|---|---|
| `hyo` | tokio + hyper 1.x | full-featured default: HTTP/1.1, h2, H3 frontend, TLS, tunnels |
| `hyo-uring` | monoio + io_uring | maximum-throughput HTTP/1.1 with a hand-written codec |

Both share the same configuration, routing table, health checking and metrics.

## Request path (hyper engine)

```
client ──▶ accept loop (SO_REUSEPORT, one per worker)
             └─▶ hyper auto (h1/h2 by ALPN) or quinn+h3
                    └─▶ router (longest prefix, zero alloc)
                           └─▶ LB pick (RR cursor / power-of-two-choices)
                                  └─▶ per-worker connection pool
                                         ├─ h1: keep-alive deque, ready()-gated
                                         └─ h2: one multiplexed stream per host
```

* **Router** — prefixes sorted by length; returns an `Arc` clone, no strings.
* **LB** — round-robin via a worker-local cursor; least-conn is approximated by
  *power-of-two-choices* against worker-local activity counters.
* **Pool** — `HashMap<addr, VecDeque<Idle>>`. A returned connection becomes
  reusable as soon as its response body drains (`ready()` gate); dead sockets
  are evicted lazily and retried once on a fresh connection.
* **Retries & breaker** — idempotent bodyless requests retry up to
  `upstream.retries`; hosts are ejected into passive cooldown after
  `breaker_5xx` consecutive 5xx.

## Stats

Every counter lives in the worker's shard and is written only by that thread.
`/stats` and `/metrics` sum shards on read. Latency uses log2 microsecond
histograms per shard, merged into p50/p90/p99 and Prometheus buckets.

## Hot reload

Config → new immutable `Snapshot { core, registry }` swapped through
`arc_swap::ArcSwap`. Workers load the snapshot once per request; listeners,
threads and pools are untouched. SIGHUP or `POST /admin/reload`.

## Hot upgrade

The running instance exposes `/tmp/hyo-takeover-<port>`. A freshly started
binary with `HYO_TAKEOVER_SOCK=<path>` receives every listening fd over
`SCM_RIGHTS`, acks, and the old process drains and exits. Active QUIC
connections are the only casualty (the endpoint is re-created).

## io_uring engine (`hyo-uring`)

Same sharding model, but the data path is a hand-written HTTP/1.1 codec
(httparse) over [monoio]. Connection buffers are reused `Vec`s driven by
io_uring read/write completion; the upstream pool keeps plain sockets plus one
multiplexed h2 connection when configured. Admin, metrics and health checks
stay on tokio in a background thread — they are off the hot path.
