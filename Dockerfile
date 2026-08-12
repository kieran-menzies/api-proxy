# Data plane and control plane images (architecture doc section 13.1).
#
# Hardening is applied from the first build rather than retrofitted: distroless runtime
# with no shell or package manager, non-root user, and a binary with no dynamic OpenSSL
# dependency (rustls is used instead).
#
# Build a specific image with --target:
#   docker build --target data-plane    -t api-proxy:dev .
#   docker build --target control-plane -t api-proxy-control:dev .

# --- build -------------------------------------------------------------------
FROM rust:1.94-slim-bookworm AS builder

WORKDIR /build

# Dependencies first so the layer caches independently of source changes.
COPY Cargo.toml Cargo.lock ./
COPY bundle/Cargo.toml bundle/
COPY proxy/Cargo.toml proxy/
COPY control/Cargo.toml control/
RUN mkdir -p bundle/src proxy/src control/src \
    && echo '' > bundle/src/lib.rs \
    && echo '' > proxy/src/lib.rs \
    && echo 'fn main() {}' > proxy/src/main.rs \
    && echo '' > control/src/lib.rs \
    && echo 'fn main() {}' > control/src/main.rs \
    && cargo build --release --locked --workspace \
    && rm -rf bundle/src proxy/src control/src

COPY bundle/src bundle/src
COPY proxy/src proxy/src
COPY control/src control/src
# Touch so cargo rebuilds against the real sources rather than the stub layer.
RUN find . -name '*.rs' -exec touch {} + \
    && cargo build --release --locked --workspace

# --- data plane --------------------------------------------------------------
# distroless/cc provides libc and libgcc only: no shell, no package manager, nothing for
# an attacker who achieves execution to pivot with.
FROM gcr.io/distroless/cc-debian12:nonroot AS data-plane
COPY --from=builder /build/target/release/api-proxy /usr/local/bin/api-proxy
# 65532 is distroless' `nonroot`, declared numerically so a read-only root filesystem
# resolves it without an /etc/passwd lookup.
USER 65532:65532
# Data plane and admin listeners. The admin port must not be reachable by the workload
# being constrained — see section 13.4 and the compose file.
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/api-proxy"]
CMD ["--config", "/etc/api-proxy/config.yaml"]

# --- control plane -----------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot AS control-plane
COPY --from=builder /build/target/release/api-proxy-control /usr/local/bin/api-proxy-control
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/api-proxy-control"]
CMD ["serve", "--db", "/var/lib/api-proxy/control.db", "--listen", "0.0.0.0:8081"]
