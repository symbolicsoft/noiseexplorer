#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[NoiseExplorer] Running Go Tests..."
cd "$SCRIPT_DIR/../../implementations/go/tests"
for pattern in */; do
	name="$(basename "$pattern")"
	(
		cd "$pattern"
		[ -f go.mod ] || go mod init "$name" >/dev/null 2>&1
		go mod tidy >/dev/null 2>&1
		go vet ./...
		go run "$name.noise.go"
	)
done

echo "[NoiseExplorer] Running Rust Tests..."
cd "$SCRIPT_DIR/../../implementations/rs"
cargo test --all

echo "[NoiseExplorer] Running WASM Tests..."
cd "$SCRIPT_DIR/../../implementations/wasm"
for pattern in ./*/; do
	[ -f "$pattern/Cargo.toml" ] || continue
	(
		cd "$pattern"
		wasm-pack test --release --headless --chrome
	)
done
