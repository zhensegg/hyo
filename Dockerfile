FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release && cargo build --release --example upstream --example fast_upstream
RUN cargo build --release --features uring --bin hyo-uring

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 hyo
COPY --from=build /src/target/release/hyo /usr/local/bin/hyo
COPY --from=build /src/target/release/hyo-uring /usr/local/bin/hyo-uring
COPY --from=build /src/target/release/examples/upstream /usr/local/bin/hyo-upstream
COPY --from=build /src/target/release/examples/fast_upstream /usr/local/bin/hyo-fast-upstream
COPY config-docker.toml /etc/hyo/config.toml
USER hyo
EXPOSE 8080 9999
HEALTHCHECK --interval=10s --timeout=2s --start-period=3s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9999/healthz || exit 1
CMD ["hyo", "/etc/hyo/config.toml"]
