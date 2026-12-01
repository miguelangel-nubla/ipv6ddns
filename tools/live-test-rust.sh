#!/bin/sh
# The live tests of the Rust rewrite: against a real Linux kernel, in network namespaces. They
# need root, so they run in a privileged container, with the sources mounted. The lints run
# there first, with the live tests' code, which only Linux compiles.
#
#   tools/live-test-rust.sh [the arguments of the test binary, as a test's name]
#
# The build and the downloaded crates are kept in two Docker volumes, for the next run.
set -eu
cd "$(dirname "$0")/.."

docker build -q -t ipv6ddns-live-rust - <<'DOCKERFILE' >/dev/null
FROM rust:1-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 dnsutils && rm -rf /var/lib/apt/lists/*
DOCKERFILE

# Each test makes its own interfaces, with IPv6, which Docker leaves off in a container.
exec docker run --rm --privileged \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$PWD":/src:ro \
    -v ipv6ddns-live-rust-target:/target \
    -v ipv6ddns-live-rust-cargo:/usr/local/cargo/registry \
    -v ipv6ddns-live-rust-rustup:/usr/local/rustup \
    -e CARGO_TARGET_DIR=/target \
    -w /src \
    ipv6ddns-live-rust \
    sh -c 'cargo clippy --locked --workspace --all-targets --features live -- -D warnings || exit 1; for package in discovery ipv6ddns; do cargo test --locked -p "$package" --features live --test live -- --test-threads=1 "$@" || exit 1; done' live "$@"
