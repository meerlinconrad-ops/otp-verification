#!/usr/bin/env python3
"""
Extract formally verified Lean 4 proofs and C-to-Rust security migrations into
ChatML JSONL datasets (`lora/data/train.jsonl`, `lora/data/valid.jsonl`) compatible
with both Apple Silicon `mlx_lm.lora` and HuggingFace TRL `SFTTrainer`.

Usage:
    python3 scripts/extract_lora_dataset.py
    python3 scripts/extract_lora_dataset.py --validate
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
C_LEGACY = ROOT / "c-legacy" / "otp_vulnerable.c"
RUST_LIB = ROOT / "rust" / "src" / "lib.rs"
DNS_ROOT = ROOT.parent / "verified-dns-rs"
OUT_DIR = ROOT / "lora" / "data"

SYSTEM_LEAN = (
    "You are a formal verification engineer specializing in Lean 4 (Mathlib v4.35.0) "
    "and applied cryptography. Produce complete, tactic-verified Lean 4 proofs with zero `sorry`."
)

SYSTEM_RUST = (
    "You are a systems security engineer specializing in C-to-Rust memory-safety migrations "
    "and constant-time, formally specified cryptography. Always enforce `#![forbid(unsafe_code)]`, "
    "compile-time ownership invariants, zeroize-on-drop, and constant-time comparisons."
)

DECL_RE = re.compile(
    r"(?P<doc>(?:/--[\s\S]*?-/\s*)?)"
    r"(?P<header>(?:lemma|theorem)\s+[A-Za-z0-9_']+[\s\S]*?:=\s*by)"
    r"(?P<body>[\s\S]*?)(?=\n(?:/--|\s*(?:lemma|theorem|def|structure|instance|abbrev|namespace|end\s|noncomputable|-- =))|\Z)",
    re.MULTILINE,
)


def strip_lean_comments(text: str) -> str:
    text = re.sub(r"/-[\s\S]*?-/", "", text)
    return re.sub(r"--[^\n]*", "", text)


def extract_lean_pairs_from_dir(src_dir: Path, label_prefix: str) -> list[dict]:
    records: list[dict] = []
    if not src_dir.exists():
        return records
    for lean_file in sorted(src_dir.glob("*.lean")):
        if lean_file.name == "Main.lean":
            continue
        text = lean_file.read_text(encoding="utf-8")
        if re.search(r"\bsorry\b", strip_lean_comments(text)):
            raise ValueError(f"Refusing to extract dataset: `{lean_file.name}` contains `sorry`.")

        for match in DECL_RE.finditer(text):
            doc = match.group("doc").strip()
            header = match.group("header").strip()
            body = match.group("body").rstrip()
            if not body.strip():
                continue

            prompt_parts = [f"File: `{label_prefix}/{lean_file.name}`"]
            if doc:
                prompt_parts.append(doc)
            prompt_parts.append(
                f"Complete the following Lean 4 proof without using `sorry`:\n\n```lean\n{header}\n  sorry\n```"
            )

            records.append(
                {
                    "messages": [
                        {"role": "system", "content": SYSTEM_LEAN},
                        {"role": "user", "content": "\n\n".join(prompt_parts)},
                        {"role": "assistant", "content": f"```lean\n{header}{body}\n```"},
                    ]
                }
            )
    return records


def extract_lean_pairs() -> list[dict]:
    records = extract_lean_pairs_from_dir(SRC_DIR, "src")
    records.extend(extract_lean_pairs_from_dir(DNS_ROOT / "src", "verified-dns-rs/src"))
    return records


def extract_migration_pairs() -> list[dict]:
    if not C_LEGACY.exists() or not RUST_LIB.exists():
        return []
    c_code = C_LEGACY.read_text(encoding="utf-8").strip()
    rust_code = RUST_LIB.read_text(encoding="utf-8").strip()

    pairs = [
        {
            "messages": [
                {"role": "system", "content": SYSTEM_RUST},
                {
                    "role": "user",
                    "content": (
                        "Migrate this vulnerable C One-Time Pad and MAC verification code to "
                        "`#![forbid(unsafe_code)]` Rust. Eliminate CWE-120 (buffer overflow), "
                        "CWE-323 (key reuse / Two-Time Pad), CWE-208 (timing side-channel), "
                        "and CWE-244 (unzeroized key memory):\n\n```c\n"
                        f"{c_code}\n```"
                    ),
                },
                {"role": "assistant", "content": f"```rust\n{rust_code}\n```"},
            ]
        },
        {
            "messages": [
                {"role": "system", "content": SYSTEM_RUST},
                {
                    "role": "user",
                    "content": (
                        "How can Rust's type system enforce the Lean 4 Two-Time Pad invariant "
                        "(`two_time_pad_kpa`) at compile time so a One-Time Pad key can never be reused?"
                    ),
                },
                {
                    "role": "assistant",
                    "content": (
                        "Define `OneTimeKey<const L: usize>` without `Copy` or `Clone`, and make "
                        "`encrypt(self, msg: &BitString<L>) -> BitString<L>` take `self` by value. "
                        "Rust's affine ownership semantics move and drop the key on first use, "
                        "turning accidental key reuse into a compile-time error. Implement `Drop` "
                        "to overwrite the key bytes with `0` and pass `&self.bytes` to "
                        "`std::hint::black_box` to prevent dead-store elimination."
                    ),
                },
            ]
        },
    ]

    dns_c = DNS_ROOT / "c-legacy" / "dns_vulnerable.c"
    dns_rs = DNS_ROOT / "rust" / "src" / "lib.rs"
    if dns_c.exists() and dns_rs.exists():
        pairs.append(
            {
                "messages": [
                    {"role": "system", "content": SYSTEM_RUST},
                    {
                        "role": "user",
                        "content": (
                            "Migrate this vulnerable C RFC 1035 DNS wire-format name parser to "
                            "`#![forbid(unsafe_code)]` Rust, eliminating CWE-835 (compression pointer "
                            "infinite loops), CWE-125 (out-of-bounds reads), and CWE-120 (buffer overflow):\n\n```c\n"
                            f"{dns_c.read_text(encoding='utf-8').strip()}\n```"
                        ),
                    },
                    {"role": "assistant", "content": f"```rust\n{dns_rs.read_text(encoding='utf-8').strip()}\n```"},
                ]
            }
        )
    return pairs


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def validate_jsonl(path: Path) -> int:
    if not path.exists():
        raise FileNotFoundError(f"Missing dataset file: {path}")
    count = 0
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        obj = json.loads(line)
        msgs = obj.get("messages")
        if not isinstance(msgs, list) or len(msgs) < 3:
            raise ValueError(f"{path}:{idx}: expected >= 3 chat messages")
        assistant = msgs[-1]["content"]
        if re.search(r"\bsorry\b", assistant):
            raise ValueError(f"{path}:{idx}: assistant output contains `sorry`")
        count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & validate LoRA fine-tuning datasets.")
    parser.add_argument("--validate", action="store_true", help="Validate existing JSONL files only.")
    args = parser.parse_args()

    train_path = OUT_DIR / "train.jsonl"
    valid_path = OUT_DIR / "valid.jsonl"

    if args.validate:
        n_train = validate_jsonl(train_path)
        n_valid = validate_jsonl(valid_path)
        print(f"Validated LoRA dataset: train={n_train}, valid={n_valid} (0 `sorry`, 100% valid JSONL)")
        return 0

    all_rows = extract_lean_pairs() + extract_migration_pairs()
    if len(all_rows) < 4:
        print("Error: too few examples extracted.", file=sys.stderr)
        return 1

    split_idx = max(1, int(len(all_rows) * 0.8))
    train_rows = all_rows[:split_idx]
    valid_rows = all_rows[split_idx:]

    write_jsonl(train_path, train_rows)
    write_jsonl(valid_path, valid_rows)

    print(f"Generated {train_path.relative_to(ROOT)} ({len(train_rows)} rows)")
    print(f"Generated {valid_path.relative_to(ROOT)} ({len(valid_rows)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
