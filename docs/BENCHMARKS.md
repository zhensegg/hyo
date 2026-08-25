# Benchmarks

## Setup

* WSL2 VM, 28 logical cores (laptop class) — **everything on one box**:
  wrk, hyo and the upstreams all fight for the same CPU. This is the worst
  case for a proxy; treat the numbers as a floor, not a ceiling.
* Backend: raw-socket HTTP server, canned minimal response (~40 bytes).
* Client: `wrk` inside the same Docker network (`--network host`).

Reproduce:

```bash
docker build -t hyo .
# two minimal backends
docker run -d --name b1 --network host -e ROLE=backend -e BACKEND_PORT=9003 -e TINY=1 hyo
docker run -d --name b2 --network host -e ROLE=backend -e BACKEND_PORT=9004 -e TINY=1 hyo
# proxy (io_uring engine): add --security-opt seccomp=unconfined and
# entrypoint hyo-uring for the uring build
docker run -d --name p --network host -e CONFIG=/etc/hyo/bench.toml hyo
wrk -t12 -c1024 -d15s http://127.0.0.1:8080/bench/static
```

## Results

Multiple 15 s runs, best of 3, wrk 12 threads / 1024 connections:

| engine | req/s | notes |
|---|---|---|
| `hyo-uring` | **778 k** | custom h1 codec over io_uring |
| `hyo` (tokio/hyper) | 752 k | HTTP/1.1 keep-alive pool |

Latency p99 stays under ~2 ms while the box is saturated by the load generator
and backends themselves.

Earlier revisions of the same proxy measured ~100 k RPS — the thread-per-core
rewrite plus the io_uring path is an **8x** improvement on identical hardware.

## Reading the numbers

The bottleneck here is the *stand*: wrk and two backends consume roughly half
the cores, so the proxy never runs alone. On dedicated hardware with a separate
load generator both engines are expected to scale further with core count —
that measurement needs a second machine and is tracked as future work.

A regression like a 20x drop from enabling upgrades machinery was caught by
exactly this harness (upgrades mode is now enabled only when `[tunnel]` is on).
