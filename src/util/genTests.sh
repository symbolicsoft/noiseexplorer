#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

echo "[NoiseExplorer] Running Go tests..."
GO_TESTS_DIR="$ROOT_DIR/implementations/go/tests"
cleanup_go() {
	rm -f "$GO_TESTS_DIR/go.mod" "$GO_TESTS_DIR/go.sum"
}
trap cleanup_go EXIT
(
	cd "$GO_TESTS_DIR"
	[ -f go.mod ] || go mod init noiseexplorertests >/dev/null 2>&1
	go mod tidy >/dev/null 2>&1
	go vet ./...
	for pattern in */; do
		name="$(basename "$pattern")"
		go run "$pattern/$name.noise.go"
	done
)
cleanup_go
trap - EXIT

echo "[NoiseExplorer] Running Rust tests and clippy..."
(
	cd "$ROOT_DIR/implementations/rs"
	cargo clippy --all-targets -- -D warnings
	cargo test --all
)

echo "[NoiseExplorer] Running Wasm checks and tests..."
export CARGO_TARGET_DIR="$ROOT_DIR/implementations/wasm/target"
for pattern in "$ROOT_DIR/implementations/wasm"/*/; do
	[ -f "$pattern/Cargo.toml" ] || continue
	(
		cd "$pattern"
		cargo clippy --all-targets -- -D warnings
		cargo test --lib
	)
done
