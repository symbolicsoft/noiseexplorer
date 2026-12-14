#!/bin/bash
set -e
echo "[NoiseExplorer] Generating implementations..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
for pattern in ../patterns/*.noise; do
	node noiseExplorer.js \
		--generate=go --pattern="$pattern"
	node noiseExplorer.js \
		--generate=rs --pattern="$pattern"
	node noiseExplorer.js \
		--generate=wasm --pattern="$pattern"
done

cd "$SCRIPT_DIR/../../implementations/rs"
bash prep_tests
