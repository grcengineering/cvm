# SSCS: Pin base images by digest, not tag (How-to-Harden control 2.3).
# Renovate will auto-update digests via PR. To refresh a digest manually:
#   docker buildx imagetools inspect <image>:<tag> --format '{{.Manifest.Digest}}'
# Digests below resolved 2026-09-12. The tag is kept alongside the digest so
# Renovate can still track the tag; the digest is what actually gets pulled.

# Stage 1: Build
# renovate: datasource=docker depName=cgr.dev/chainguard/rust
FROM cgr.dev/chainguard/rust:latest-dev@sha256:2797424582bc3fab467e27cfc7b1a66d31ac57a6b5b4bd8f2d90059a6a1ec9d8 AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-musl \
    --no-default-features --features server,github,okta,storage-keychain

# Stage 2: Runtime (distroless, ~2-3 MB, nonroot by default)
# renovate: datasource=docker depName=cgr.dev/chainguard/static
FROM cgr.dev/chainguard/static:latest@sha256:207a5673ab31ed83332e54ae33d0f1de4adb5984bd93b8309789889e7bf30ba6
COPY --from=builder /app/target/x86_64-unknown-linux-musl/release/cvm /cvm
USER nonroot
ENTRYPOINT ["/cvm"]
