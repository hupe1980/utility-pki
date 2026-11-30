# utility-pki tasks. `just` lists them; `just ci` runs what CI gates on.

# CI denies warnings in every job, so the local gate does too.
export RUSTFLAGS := "-D warnings"

msrv := "1.85"
targets := "thumbv7em-none-eabihf riscv32imac-unknown-none-elf wasm32-unknown-unknown"

# List the recipes.
default:
    @just --list --unsorted

# Everything CI gates on, in one run.
[group('gate')]
ci: lint test no-std panic-free deps

# Tests (all features and core only) and the examples.
[group('gate')]
test:
    cargo test --all-features
    cargo test --no-default-features --lib
    cargo run -q --example profiles
    cargo run -q --example openssl
    cargo run -q --features x509 --example certificate

# Formatting, clippy (pedantic, warnings denied) and rustdoc.
[group('gate')]
lint:
    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# The core and the x509 feature build without std and without an allocator.
[group('gate')]
no-std:
    #!/usr/bin/env bash
    set -euo pipefail
    for t in {{ targets }}; do
        rustup target add "$t" >/dev/null 2>&1 || true
        cargo build -q --target "$t" --no-default-features
        cargo build -q --target "$t" --no-default-features --features x509
        echo "no_std ok: $t"
    done

# A Cortex-M release build contains no panic machinery (LTO off, so the check is strict).
[group('gate')]
panic-free:
    #!/usr/bin/env bash
    set -euo pipefail
    CARGO_PROFILE_RELEASE_LTO=false cargo build -q --release --target thumbv7em-none-eabihf --no-default-features --features x509
    lib=$(find target/thumbv7em-none-eabihf/release -name 'libutility_pki*.rlib' | head -1)
    if nm "$lib" 2>/dev/null | grep -E 'core[0-9]+panicking|panic_fmt'; then
        echo "a panic path is reachable from the library"; exit 1
    fi
    echo "no panic symbols"

# No runtime dependency with any feature (THREAT_MODEL.md SR-011).
[group('gate')]
deps:
    #!/usr/bin/env bash
    set -euo pipefail
    deps=$(cargo tree -e normal --all-features --prefix none | sort -u | grep -v '^utility-pki ' || true)
    if [ -n "$deps" ]; then echo "runtime dependencies found:"; echo "$deps"; exit 1; fi
    echo "no runtime dependencies"

# Format the code and apply clippy's suggestions.
[group('dev')]
fix:
    cargo fmt --all
    cargo clippy --all-targets --all-features --fix --allow-dirty --allow-staged

# Build the API docs and open them.
[group('dev')]
doc:
    cargo doc --no-deps --all-features --open

# Check a DER certificate against every profile.
[group('dev')]
check-cert path:
    cargo run -q --features x509 --example certificate -- {{ path }}

# Print a profile as an openssl.cnf section (bdew-as4, bsi-tr-03116-3, bsi-tr-02102-2).
[group('dev')]
export-openssl profile="bdew-as4":
    cargo run -q --example openssl -- {{ profile }}

# Every exported name is accepted by the local OpenSSL (>= 3.2).
[group('verify')]
openssl:
    cargo test --test openssl -- --ignored

# Fuzz the DER reader (nightly, cargo-fuzz; THREAT_MODEL.md SR-001).
[group('verify')]
fuzz seconds="600":
    cd fuzz && cargo +nightly fuzz run certificate -- -max_total_time={{ seconds }}

# Build and test on the minimum supported Rust version.
[group('verify')]
msrv:
    cargo +{{ msrv }} test --all-features

# Licences, advisories, duplicate and unknown sources (cargo-deny).
[group('verify')]
deny:
    cargo deny check

# Regenerate the DER test fixtures (OpenSSL >= 3.2).
[group('verify')]
fixtures:
    sh tests/data/gen.sh

# Everything before a release: the gate, MSRV, OpenSSL, deny, site and a package dry run.
[group('release')]
release-check: ci msrv openssl deny site-check
    ! cargo package --list --allow-dirty | grep -q '^fuzz/'
    cargo publish --dry-run --allow-dirty

# Serve the website with live reload.
[group('site')]
site:
    zola --root site serve

# Build the website and check its links.
[group('site')]
site-check:
    zola --root site build
    zola --root site check
