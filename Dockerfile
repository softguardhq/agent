# syntax=docker/dockerfile:1
#
# Multi-stage build for softguard-agent.
#
# Stage 1: compile the eBPF object (nightly + bpfel target).
# Stage 2: compile the userspace binary (stable).
# Stage 3: minimal runtime image with both.
#
# Build from the repo root:
#   docker build -t softguard/agent:latest -f Dockerfile .

# ---------- Stage 1 — eBPF object ----------
FROM rust:1-slim-bookworm AS ebpf

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential llvm clang lld pkg-config libelf-dev zlib1g-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install nightly \
 && rustup component add rust-src --toolchain nightly \
 && rustup component add rustc-dev llvm-tools-preview --toolchain nightly

# bpf-linker: upstream's prebuilt static (musl) binary, pinned and
# checksum-verified. Building it from source needs a matching system
# LLVM (libLLVM.so) that bookworm doesn't ship; on arm64 that broke the
# build outright once 0.13.0 came out.
ARG BPF_LINKER_VERSION=v0.13.0
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl zstd \
 && rm -rf /var/lib/apt/lists/* \
 && case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) T=x86_64;  SHA=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410 ;; \
      arm64) T=aarch64; SHA=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452 ;; \
      *) echo "unsupported arch"; exit 1 ;; \
    esac \
 && curl -fsSL -o /tmp/bpf-linker.tar.zst \
      "https://github.com/aya-rs/bpf-linker/releases/download/${BPF_LINKER_VERSION}/bpf-linker-${T}-unknown-linux-musl.tar.zst" \
 && echo "${SHA}  /tmp/bpf-linker.tar.zst" | sha256sum -c - \
 && tar --zstd -xf /tmp/bpf-linker.tar.zst -C /usr/local/bin \
 && rm /tmp/bpf-linker.tar.zst \
 && bpf-linker --version

WORKDIR /build
# Copy workspace Cargo.toml so `softguard-agent-common`'s workspace-inherited
# fields (edition, version, etc.) can be resolved during the eBPF build.
COPY Cargo.toml Cargo.lock ./
COPY softguard-agent-common softguard-agent-common
COPY softguard-agent-ebpf   softguard-agent-ebpf

WORKDIR /build/softguard-agent-ebpf
RUN cargo +nightly build -Z build-std=core --target bpfel-unknown-none --release

# ---------- Stage 2 — userspace ----------
FROM rust:1-slim-bookworm AS userspace

RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY softguard-agent         softguard-agent
COPY softguard-agent-common  softguard-agent-common
COPY xtask                   xtask

RUN cargo build --release -p softguard-agent \
 && strip target/release/softguard-agent

# ---------- Stage 3 — runtime ----------
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tini \
 && rm -rf /var/lib/apt/lists/*

COPY --from=userspace /build/target/release/softguard-agent /usr/local/bin/softguard-agent
COPY --from=ebpf /build/softguard-agent-ebpf/target/bpfel-unknown-none/release/softguard-agent-ebpf \
     /usr/lib/softguard-agent/softguard-agent-ebpf

# Optional BTFHub bundle. Empty by default; populate by running
# `scripts/fetch-btfhub.sh` before the build.
COPY btfhub /usr/lib/softguard-agent/btfhub

ENV SOFTGUARD_EBPF_OBJECT=/usr/lib/softguard-agent/softguard-agent-ebpf
ENV SOFTGUARD_BTFHUB_DIR=/usr/lib/softguard-agent/btfhub

# Agent needs root/CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN at runtime — don't
# drop privileges inside the image. The DaemonSet / `docker run` command
# is responsible for granting the minimum required caps.

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/softguard-agent"]
