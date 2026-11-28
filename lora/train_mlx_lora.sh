#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[1/3] Extracting & validating formally verified Lean 4 + Rust LoRA dataset..."
python3 scripts/extract_lora_dataset.py
python3 scripts/extract_lora_dataset.py --validate

echo "[2/3] Checking mlx-lm installation..."
if ! python3 -c "import mlx_lm" 2>/dev/null; then
  echo "mlx-lm not installed. Install with: pip install mlx-lm"
  exit 1
fi

echo "[3/3] Starting LoRA post-training on Apple Silicon..."
python3 -m mlx_lm.lora --config lora/mlx_lora_config.yaml
