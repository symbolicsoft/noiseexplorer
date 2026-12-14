#!/bin/bash
set -e
echo "[NoiseExplorer] Compiling WASM Binaries..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/../../implementations/wasm"
for pattern in ./*/; do
	[ -f "$pattern/Cargo.toml" ] || continue
	name="$(basename "$pattern")"
	lower="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')"
	(
		cd "$pattern"
		wasm-pack build --target web --release --scope "noiseexplorer_${lower}"
		rm -f pkg/.gitignore
	)
done
