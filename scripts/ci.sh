#!/usr/bin/env bash
set -euo pipefail

python3 scripts/release.py check
python3 -B -m unittest discover -s scripts
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
cargo package --locked --workspace
