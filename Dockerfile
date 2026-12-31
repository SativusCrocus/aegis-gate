# Multi-stage hardened container for air-gapped CI/CD & MDM admission gating
FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY crates ./crates
COPY tests ./tests
RUN cargo build --release --locked -p aegis-cli

FROM debian:bookworm-slim AS runtime
RUN groupadd -g 65532 aegis && useradd -u 65532 -g 65532 -m -s /usr/sbin/nologin aegis
COPY --from=builder /src/target/release/aegis-gate /usr/local/bin/aegis-gate
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/aegis-gate"]
CMD ["--help"]
