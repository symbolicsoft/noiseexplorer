#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
for pattern in ../patterns/*.noise; do
	base="$(basename "$pattern")"
	node noiseExplorer.js --render \
		--pattern="../patterns/$base" \
		--activeModel="../models/$base.active.pv" \
		--activeResults="../results/$base.active.txt" \
		--passiveResults="../results/$base.passive.txt"
done
