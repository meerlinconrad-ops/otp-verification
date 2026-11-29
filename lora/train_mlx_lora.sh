#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON_BIN="python3"
if ! "$PYTHON_BIN" -c "import mlx_lm" 2>/dev/null; then
  if [ -x "$HOME/.venv-vllm-metal/bin/python" ] && "$HOME/.venv-vllm-metal/bin/python" -c "import mlx_lm" 2>/dev/null; then
    PYTHON_BIN="$HOME/.venv-vllm-metal/bin/python"
  else
    echo "mlx-lm not installed. Install with: pip install 'mlx-lm[train]'"
    exit 1
  fi
fi

echo "[1/3] Extracting & validating formally verified Lean 4 + Rust LoRA dataset..."
"$PYTHON_BIN" scripts/extract_lora_dataset.py
"$PYTHON_BIN" scripts/extract_lora_dataset.py --validate

echo "[2/3] Using Python runtime: $PYTHON_BIN"
echo "[3/3] Starting LoRA post-training on Apple Silicon (mlx-lm)..."
"$PYTHON_BIN" -m mlx_lm lora --config lora/mlx_lora_config.yaml
