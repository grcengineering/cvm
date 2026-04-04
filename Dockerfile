# SSCS: Pin base images by digest, not tag (How-to-Harden control 2.3).
# Renovate will auto-update digests via PR. Run `docker pull` + `docker inspect`
# to get current digests if updating manually.

# Stage 1: Build
# renovate: datasource=docker depName=cgr.dev/chainguard/rust
FROM cgr.dev/chainguard/rust:latest-dev AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-musl \
    --no-default-features --features server,github,okta,storage-keychain

# Stage 2: Runtime (distroless, ~2-3 MB, nonroot by default)
# renovate: datasource=docker depName=cgr.dev/chainguard/static
FROM cgr.dev/chainguard/static:latest
COPY --from=builder /app/target/x86_64-unknown-linux-musl/release/cvm /cvm
USER nonroot
ENTRYPOINT ["/cvm"]
