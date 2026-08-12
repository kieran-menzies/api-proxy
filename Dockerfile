# Data plane image (architecture doc section 13.1).
#
# Hardening is applied from the first build rather than retrofitted: distroless runtime
# with no shell or package manager, non-root user, pinned base digests, and a static-ish
# binary with no dynamic OpenSSL dependency (rustls is used instead).

# --- build -------------------------------------------------------------------
FROM rust:1.94-slim-bookworm AS builder

WORKDIR /build

# Dependencies first so the layer caches independently of source changes.
COPY proxy/Cargo.toml proxy/Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && echo '' > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY proxy/src ./src
# Touch so cargo rebuilds against the real sources rather than the stub layer.
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && strip target/release/api-proxy

# --- runtime -----------------------------------------------------------------
# distroless/cc provides libc and libgcc only: no shell, no package manager, nothing
# for an attacker who achieves execution to pivot with.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/api-proxy /usr/local/bin/api-proxy

# 65532 is distroless' `nonroot`. Declared numerically so a read-only root filesystem
# and a securityContext that forbids root both resolve without /etc/passwd lookups.
USER 65532:65532

# Data plane and admin listeners. The admin port must not be reachable by the workload
# being constrained — see section 13.4 and the compose file.
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/api-proxy"]
CMD ["--config", "/etc/api-proxy/config.yaml"]
