#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/../../../models"

echo "IKpsk2"
proverif IKpsk2.noise.active.pv > ../results/IKpsk2.noise.active.txt
proverif IKpsk2.noise.passive.pv > ../results/IKpsk2.noise.passive.txt
date

