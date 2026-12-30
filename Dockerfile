# Reproducible, path-stripped build container for Torsor (requires Cargo.lock)
FROM rust:1.88-slim-bookworm AS builder

WORKDIR /torsor-src

ENV CARGO_HOME=/cargo \
    RUSTFLAGS="--remap-path-prefix=/torsor-src=/src --remap-path-prefix=/cargo=/cargo-deps --remap-path-prefix=/usr/local/rustup=/rustup -C strip=symbols -C debuginfo=0" \
    SOURCE_DATE_EPOCH=1704067200 \
    TZ=UTC \
    LC_ALL=C

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --workspace

FROM debian:bookworm-slim AS runtime

RUN groupadd --gid 1000 torsor && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin torsor
USER torsor
WORKDIR /home/torsor

COPY --from=builder /torsor-src/target/release/torsor-cli /usr/local/bin/torsor-cli

ENTRYPOINT ["/usr/local/bin/torsor-cli"]
