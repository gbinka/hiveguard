# HiveGuard — Multi-stage Docker build
# Build: docker build -t hiveguard .
# Run:   docker run --network host --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_READ_SEARCH -v /etc/hiveguard:/etc/hiveguard hiveguard

# ============================================================
# Stage 1: Builder
# ============================================================
# Keep in step with rust-toolchain.toml.
FROM rust:1.91.1-bookworm AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends cmake && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .

# Cache mounts (BuildKit, the default builder) keep rebuilds short.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked -p hiveguard-daemon --bin hiveguard-daemon && \
    cp target/release/hiveguard-daemon /hiveguard

# ============================================================
# Stage 2: Runtime
# ============================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        nftables \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create directories
RUN mkdir -p /etc/hiveguard /var/lib/hiveguard

# Copy binary from builder
COPY --from=builder /hiveguard /usr/local/bin/hiveguard

# Copy default config
COPY config.example.yaml /etc/hiveguard/config.yaml

# Volumes for config and state persistence
VOLUME ["/etc/hiveguard", "/var/lib/hiveguard"]

# Expose ports: gossip (QUIC) + REST API
EXPOSE 7946/udp 8443/tcp

# Runs as root: Docker gives --cap-add capabilities to root only, and without
# NET_ADMIN `nft` is refused. Start it with --cap-drop ALL and add back the two
# it needs (docs/MANUAL.md, "Docker Install").

ENTRYPOINT ["/usr/local/bin/hiveguard"]
CMD ["-c", "/etc/hiveguard/config.yaml"]
