#!/bin/bash
set -e
echo "[NoiseExplorer] Generating models..."
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
for pattern in ../patterns/*.noise; do
	node noiseExplorer.js \
		--generate=pv --pattern="$pattern" --attacker=active
	node noiseExplorer.js \
		--generate=pv --pattern="$pattern" --attacker=passive
done
