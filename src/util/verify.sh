#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
MODELS_DIR="$ROOT_DIR/models"
RESULTS_DIR="$ROOT_DIR/results"

PARSE_ONLY=0
MODES="active passive"
SKIP_LIST=""
PATTERNS=()

usage() {
	cat <<'EOF'
Usage: verify.sh [options] [PATTERN ...]

Run ProVerif on Noise Explorer models (replaces legacy verif1..12 scripts).

Options:
  --all                 Verify all patterns in patterns/*.noise (default if none given)
  --parse-only          Only syntax/type-check models with `proverif -parse-only`
  --mode=MODE           Run only `active`, `passive`, or `both` (default: both)
  --skip=P1,P2,...      Comma-separated pattern names to skip (e.g. --skip=IKpsk2,XXpsk3)
  -h, --help            Show this help message

Examples:
  ./src/util/verify.sh --parse-only
  ./src/util/verify.sh NNpsk0 KNpsk0 INpsk1
  ./src/util/verify.sh --all --skip=IKpsk2,XXpsk3
EOF
}

for arg in "$@"; do
	case "$arg" in
		-h|--help)
			usage
			exit 0
			;;
		--all)
			;;
		--parse-only)
			PARSE_ONLY=1
			;;
		--mode=active)
			MODES="active"
			;;
		--mode=passive)
			MODES="passive"
			;;
		--mode=both)
			MODES="active passive"
			;;
		--skip=*)
			SKIP_LIST=",${arg#--skip=},"
			;;
		-*)
			echo "[NoiseExplorer] Unknown option: $arg" >&2
			usage >&2
			exit 1
			;;
		*)
			PATTERNS+=("${arg%.noise}")
			;;
	esac
done

PROVERIF_BIN="${PROVERIF:-$(command -v proverif 2>/dev/null || true)}"
if [ -z "$PROVERIF_BIN" ]; then
	echo "[NoiseExplorer] Error: proverif not found on PATH (set PROVERIF=/path/to/proverif)." >&2
	exit 1
fi

if [ ${#PATTERNS[@]} -eq 0 ]; then
	for f in "$ROOT_DIR/patterns"/*.noise; do
		PATTERNS+=("$(basename "$f" .noise)")
	done
fi

should_skip() {
	case "$SKIP_LIST" in
		*",$1,"*) return 0 ;;
		*) return 1 ;;
	esac
}

if [ "$PARSE_ONLY" -eq 1 ]; then
	count=0
	for name in "${PATTERNS[@]}"; do
		should_skip "$name" && continue
		for mode in $MODES; do
			model="$MODELS_DIR/$name.noise.$mode.pv"
			out="$("$PROVERIF_BIN" -parse-only "$model" 2>&1)"
			if [ -n "$out" ]; then
				echo "[NoiseExplorer] ProVerif warning/error in $model:" >&2
				echo "$out" >&2
				exit 1
			fi
			count=$((count + 1))
		done
	done
	echo "[NoiseExplorer] ProVerif -parse-only passed on $count models (0 errors, 0 warnings)."
	exit 0
fi

mkdir -p "$RESULTS_DIR"
for name in "${PATTERNS[@]}"; do
	if should_skip "$name"; then
		echo "[NoiseExplorer] Skipping $name"
		continue
	fi
	for mode in $MODES; do
		model="$MODELS_DIR/$name.noise.$mode.pv"
		result="$RESULTS_DIR/$name.noise.$mode.txt"
		t0=$(date +%s)
		echo "[NoiseExplorer] Verifying $name ($mode)..."
		"$PROVERIF_BIN" "$model" > "$result" 2>&1
		t1=$(date +%s)
		echo "[NoiseExplorer] Done $name ($mode) in $((t1 - t0))s -> results/$name.noise.$mode.txt"
	done
done
