#!/usr/bin/env python3
"""
Local-AI Formal Verification Loop (Expert Iteration / Zero-Cloud-Token Proof Search).

Connects to any local OpenAI-compatible inference server (`llama-server`, Ollama,
`mlx_lm.server`, vLLM), asks the local model to replace `sorry` in a Lean 4 target
file, verifies the candidate with `lake build`, feeds exact Lean compiler errors
back into the next round, and appends verified proofs to `lora/data/synthetic_verified.jsonl`
for LoRA post-training.

Example:
    llama-server -m ~/Models/Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf --port 8080
    python3 scripts/local_lean_loop.py --file src/OtpAttacks.lean --target OtpAttacks --max-iters 5
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_OUT = ROOT / "lora" / "data" / "synthetic_verified.jsonl"

SYSTEM_PROMPT = (
    "You are an expert Lean 4 (Mathlib v4.35.0) theorem prover. "
    "Return ONLY the complete, updated Lean 4 file inside a single ```lean ... ``` block. "
    "Never use `sorry` or `axiom`."
)


def call_local_llm(endpoint: str, model: str, messages: list[dict], temperature: float) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": 2048,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{endpoint.rstrip('/')}/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def extract_lean_code(response: str) -> str:
    match = re.search(r"```(?:lean4?|)\n([\s\S]*?)```", response)
    return match.group(1).strip() + "\n" if match else response.strip() + "\n"


def run_lake_build(target: str) -> tuple[bool, str]:
    env = os.environ.copy()
    elan_bin = str(Path.home() / ".elan" / "bin")
    env["PATH"] = f"{elan_bin}:{env.get('PATH', '')}"
    proc = subprocess.run(
        ["lake", "build", target],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def log_verified_sample(original: str, verified: str) -> None:
    SYNTHETIC_OUT.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Complete all `sorry` proofs in this Lean 4 file:\n\n```lean\n{original}\n```"},
            {"role": "assistant", "content": f"```lean\n{verified}\n```"},
        ]
    }
    with SYNTHETIC_OUT.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Local-AI Lean 4 proof-search & LoRA flywheel.")
    parser.add_argument("--file", required=True, help="Relative path to Lean 4 file (e.g. src/OtpAttacks.lean)")
    parser.add_argument("--target", required=True, help="Lake build target (e.g. OtpAttacks)")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8080/v1", help="OpenAI-compatible local endpoint")
    parser.add_argument("--model", default="local-model", help="Model name reported by local server")
    parser.add_argument("--max-iters", type=int, default=5, help="Max compiler-guided repair iterations")
    parser.add_argument("--temperature", type=float, default=0.2, help="Sampling temperature")
    args = parser.parse_args()

    file_path = ROOT / args.file
    if not file_path.exists():
        print(f"File not found: {file_path}", file=sys.stderr)
        return 1

    original_source = file_path.read_text(encoding="utf-8")
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Prove all theorems in `{args.file}` with zero `sorry`:\n\n```lean\n{original_source}\n```",
        },
    ]

    for step in range(1, args.max_iters + 1):
        print(f"[iter {step}/{args.max_iters}] Querying local LLM at {args.endpoint}...")
        try:
            reply = call_local_llm(args.endpoint, args.model, messages, args.temperature)
        except urllib.error.URLError as exc:
            print(f"Could not reach local LLM server ({args.endpoint}): {exc}", file=sys.stderr)
            file_path.write_text(original_source, encoding="utf-8")
            return 2

        candidate = extract_lean_code(reply)
        if re.search(r"\b(sorry|axiom)\b", candidate):
            messages.append({"role": "assistant", "content": reply})
            messages.append({"role": "user", "content": "Rejected: output still contains `sorry` or `axiom`. Fix it."})
            continue

        file_path.write_text(candidate, encoding="utf-8")
        ok, build_log = run_lake_build(args.target)
        if ok:
            print(f"[iter {step}] VERIFIED by Lean 4 (`lake build {args.target}`)!")
            log_verified_sample(original_source, candidate)
            print(f"Appended verified proof to {SYNTHETIC_OUT.relative_to(ROOT)}")
            return 0

        print(f"[iter {step}] Lean rejected candidate; feeding compiler diagnostics back...")
        messages.append({"role": "assistant", "content": reply})
        messages.append(
            {
                "role": "user",
                "content": f"`lake build {args.target}` failed with:\n\n```\n{build_log[-2500:]}\n```\nFix the errors.",
            }
        )

    print("Max iterations reached without a verified build; restoring original file.", file=sys.stderr)
    file_path.write_text(original_source, encoding="utf-8")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
