#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --release --locked --target wasm32-unknown-unknown
wasm-bindgen --target no-modules --no-typescript --out-dir ../extension --out-name firewall target/wasm32-unknown-unknown/release/promptguard_browser.wasm
