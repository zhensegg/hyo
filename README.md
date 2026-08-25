# hyo

Высокопроизводительный HTTP-реверс-прокси на Rust (аналог Envoy, но конфиг — 30 строк).

## Архитектура v0.2: thread-per-core

- **N воркеров = N ядер**, каждый со своим `current_thread` рантаймом и своим слушателем
  (`SO_REUSEPORT` на Linux — ядро само балансит соединения по воркерам)
- **Свой пул коннектов на каждый (воркер, хост)** вместо общего hyper-util клиента:
  checkout без мьютексов, keep-alive h1 + мультиплексированный h2 на хост
- **Шардированная статистика**: счётчики и гистограммы латентности пишутся только
  локальным воркером (нет контеншна на кэш-линиях), `/stats` агрегирует шарды
  и отдаёт p50/p90/p99
- **LB без аллокаций**: round-robin курсором воркера, least_conn через
  power-of-two-choices
- Zero-copy data path: заголовки фильтруются in-place, роутинг — longest-prefix
  по Arc без строк, XFF/URI — минимальные аллокации

HTTP/1.1 + HTTP/2 (h2 prior knowledge через `http2_only = true`), health checks,
passive cooldown, graceful shutdown (10 c drain).

## Сборка и запуск

```
cargo build --release
hyo.exe config.toml        # hosts: ip:port или hostname:port
curl http://127.0.0.1:9999/stats
```

## Docker / бенчмарк

```
docker compose up -d --build
docker compose run --rm wrk -t8 -c256 -d15s --latency http://hyo:8080/api/x
```

## Ветка hyo-uring (monoio + io_uring)

Отдельный бинарник со своим HTTP/1.1-кодеком на httparse поверх monoio
(thread-per-core, io_uring): `cargo build --release --features uring --bin hyo-uring`.
Свои пулы коннектов, zero-tokio data path; admin/health остаются на tokio.

**Поддерживается:** keep-alive, Content-Length и chunked тела в обе стороны,
XFF, hop-by-hop stripping, passive cooldown + circuit breaker, retries
(идемпотентные без-body), **TLS-терминация** (ALPN http/1.1) и **TLS к апстримам**
(monoio-rustls), `Expect: 100-continue`, header read timeout, лимит тела,
graceful shutdown, websocket/upgrade-туннель (plain↔plain).

**Ограничения uring-ветки:** TLS только http/1.1 (h2-кодека нет — клиенты с ALPN h2
будут отклонены), upgrade-туннель не работает через TLS с обеих сторон, трейлеры
chunked-ответов теряются, active health check через tokio-тред.

Запуск в Docker (io_uring требует seccomp=unconfined):

```
docker compose up -d hyo-uring-noto fast1
docker compose run --rm wrk -t8 -c512 -d15s http://hyo-uring-noto:8080/bench/static
```

### Замеры

Стенд 1 — Docker bridge (WSL2, всё на одном железе, raw-socket бекенд):
wrk → hyo напрямую упирался в сетевой стек bridge (~500–650k независимо от числа wrk).

Стенд 2 — host networking (минуя bridge):

| сценарий | RPS | latency avg |
|---|---|---|
| hyo (tokio/hyper), t8/c512 | 666k | 0.78ms |
| **hyo-uring**, t8/c512 | 766k | 0.70ms |
| **hyo-uring**, t12/c1024 | **809k** | 1.4ms |
| **hyo-uring**, 2×wrk t8/c512 | 800k суммарно | — |

Эволюция: MVP ~100k → thread-per-core 651k → io_uring **809k** (+708% к исходному).

Потолок стенда — суммарный CPU (wrk + бекенды занимают половину ядер).
Для 1M+: отдельная машина под нагрузку, bare-metal Linux, SQPOLL/busy-poll.

Воспроизведение host-стенда:

```
docker build -f Dockerfile.bench -t hyo-bench .
docker run -d --name hs-b1 --network host --env ROLE=backend --env BACKEND_PORT=9003 --env TINY=1 hyo-bench
docker run -d --name hs-b2 --network host --env ROLE=backend --env BACKEND_PORT=9004 --env TINY=1 hyo-bench
docker run -d --name hs-hyo --network host --security-opt seccomp=unconfined --env ROLE=hyo-uring \
  -v "${PWD}/config-bench-host.toml:/etc/hyo/config.toml:ro" --ulimit nofile=1048576 hyo-bench
docker run --rm --network host williamyeh/wrk -t12 -c1024 -d15s http://127.0.0.1:8080/x
```

## Конфиг

```toml
[listeners.http]
addr = "0.0.0.0:8080"
http2_only = false

[admin]
addr = "127.0.0.1:9999"

[global]
workers = 0                        # 0 = число ядер
pool_max_idle = 128                # на воркер, на хост
pool_idle_timeout_secs = 90
passive_cooldown_secs = 5
request_timeout_ms = 30000         # null = без таймаута

[[upstreams]]
name = "backend"
strategy = "least_conn"            # или round_robin
protocol = "http1"                 # или "h2" (мультиплексирование к апстриму)
health_check = { path = "/healthz", interval_secs = 5, timeout_ms = 2000 }
hosts = ["127.0.0.1:9001", "127.0.0.1:9002"]

[[routes]]
path = "/"                          # longest prefix match
upstream = "backend"
```

## Прод-функции (P0)

```toml
[listeners.http]
addr = "0.0.0.0:443"
tls = { cert = "cert.pem", key = "key.pem" }   # TLS + ALPN (h2/http1.1), ротация через reload

[admin]
addr = "127.0.0.1:9999"
token = "secret"                                # Bearer для /stats /metrics /reload (пусто = open)

[global]
max_body_bytes = 33554432                       # 413 на Content-Length больше лимита
header_read_timeout_ms = 10000                  # slowloris-защита
max_conns = 200000                              # лимит одновременных соединений
access_log = true                               # access log (log_format = "json" | "text")
request_id = true                               # x-request-id генерация/проброс
trusted_proxies = ["10.0.0.0/8"]                # чьи XFF доверяем, остальным перезаписываем

[[upstreams]]
name = "backend"
tls = true                                      # TLS к апстриму (системные корни или ca_cert)
retries = 1                                     # ретраи идемпотентных без-body запросов
breaker_5xx = 5                                 # circuit breaker: eject после 5 подряд 5xx
```

Hot reload: `POST /admin/reload` или `SIGHUP` — роуты/апстримы/TLS-сертификат/лимиты
применяются без рестарта (счётчики сбрасываются).
Метрики: `GET /admin/metrics` в формате Prometheus.
systemd: `deploy/hyo.service`. Docker: non-root user + HEALTHCHECK.

## Ограничения

- Нет TLS (ни на слушателе, ни к апстримам)
- Латентность в статистике — TTFB (время до заголовков ответа)
