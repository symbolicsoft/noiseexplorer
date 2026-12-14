#!/bin/bash
set -e
echo "[NoiseExplorer] Generating implementations..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
for pattern in ../patterns/*.noise; do
	node noiseExplorer.js --generate=go --pattern="$pattern"
	node noiseExplorer.js --generate=rs --pattern="$pattern"
	node noiseExplorer.js --generate=wasm --pattern="$pattern"
done

# Sync per-crate Rust integration tests into the workspace test suite
RS_DIR="$SCRIPT_DIR/../../implementations/rs"
mkdir -p "$RS_DIR/tests"
for pattern in "$RS_DIR"/*/; do
	if [ -f "$pattern/tests/handshake.rs" ]; then
		name="$(basename "$pattern")"
		cp "$pattern/tests/handshake.rs" "$RS_DIR/tests/$name.rs"
	fi
done
