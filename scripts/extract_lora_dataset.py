#!/usr/bin/env python3
"""
Extract formally verified Lean 4 proofs (our repos + Mathlib v4.35.0 cryptographic/finite-field
modules) and C-to-Rust security migrations into ChatML JSONL datasets (`lora/data/train.jsonl`,
`lora/data/valid.jsonl`) compatible with Apple Silicon `mlx_lm` and HuggingFace TRL `SFTTrainer`.

Usage:
    python3 scripts/extract_lora_dataset.py
    python3 scripts/extract_lora_dataset.py --validate
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
C_LEGACY = ROOT / "c-legacy" / "otp_vulnerable.c"
RUST_LIB = ROOT / "rust" / "src" / "lib.rs"
DNS_ROOT = ROOT.parent / "verified-dns-rs"
MATHLIB_ROOT = ROOT / ".lake" / "packages" / "mathlib" / "Mathlib"
OUT_DIR = ROOT / "lora" / "data"

MATHLIB_CRYPTO_FILES = [
    "Data/ZMod/Basic.lean",
    "Data/ZMod/Defs.lean",
    "Data/Nat/Bitwise.lean",
    "Data/BitVec.lean",
    "Data/Fin/Basic.lean",
    "Data/Vector/Basic.lean",
    "Data/Fintype/Pi.lean",
    "Data/Fintype/Card.lean",
    "Data/Fintype/Basic.lean",
    "Algebra/Group/Basic.lean",
]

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
    r"(?P<header>(?:lemma|theorem)\s+[A-Za-z0-9_'.]+[\s\S]*?:=\s*by)"
    r"(?P<body>[\s\S]*?)(?=\n(?:/--|\s*(?:@\[|private\s+|protected\s+)?(?:lemma|theorem|def|structure|instance|abbrev|namespace|end\s|noncomputable|section|-- =))|\Z)",
    re.MULTILINE,
)


def strip_lean_comments(text: str) -> str:
    text = re.sub(r"/-[\s\S]*?-/", "", text)
    return re.sub(r"--[^\n]*", "", text)


def extract_lean_file(lean_file: Path, display_path: str, max_examples: int | None = None) -> list[dict]:
    records: list[dict] = []
    if not lean_file.exists():
        return records
    text = lean_file.read_text(encoding="utf-8")
    if re.search(r"\bsorry\b", strip_lean_comments(text)):
        raise ValueError(f"Refusing to extract dataset: `{display_path}` contains `sorry`.")

    for match in DECL_RE.finditer(text):
        doc = match.group("doc").strip()
        header = match.group("header").strip()
        body = match.group("body").rstrip()
        if not body.strip() or len(header) + len(body) > 1400 or len(header) > 600:
            continue
        if re.search(r"\bsorry\b", strip_lean_comments(body)):
            continue

        prompt_parts = [f"File: `{display_path}`"]
        if doc and len(doc) <= 400:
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
        if max_examples is not None and len(records) >= max_examples:
            break
    return records


def extract_lean_pairs() -> list[dict]:
    records: list[dict] = []
    for lean_file in sorted(SRC_DIR.glob("*.lean")):
        if lean_file.name != "Main.lean":
            records.extend(extract_lean_file(lean_file, f"src/{lean_file.name}"))

    dns_src = DNS_ROOT / "src"
    if dns_src.exists():
        for lean_file in sorted(dns_src.glob("*.lean")):
            records.extend(extract_lean_file(lean_file, f"verified-dns-rs/src/{lean_file.name}"))

    # Pull kernel-verified Lean 4.35.0 Mathlib crypto/bitwise/finite-field theorems if cached locally
    if MATHLIB_ROOT.exists():
        for rel in MATHLIB_CRYPTO_FILES:
            records.extend(extract_lean_file(MATHLIB_ROOT / rel, f"Mathlib/{rel}", max_examples=70))

    return records


def extract_migration_pairs() -> list[dict]:
    pairs: list[dict] = []
    if C_LEGACY.exists() and RUST_LIB.exists():
        pairs.append(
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
                            f"{C_LEGACY.read_text(encoding='utf-8').strip()}\n```"
                        ),
                    },
                    {"role": "assistant", "content": f"```rust\n{RUST_LIB.read_text(encoding='utf-8').strip()}\n```"},
                ]
            }
        )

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

    # Focused C-CVE -> Safe-Rust micro-patterns (high-density security migration rules)
    curated_patterns = [
        (
            "How can Rust's type system enforce the Lean 4 Two-Time Pad invariant (`two_time_pad_kpa`) at compile time?",
            "Define `OneTimeKey<const L: usize>` without `Copy` or `Clone`, and make `encrypt(self, msg: &BitString<L>) -> BitString<L>` take `self` by value. Rust's affine move semantics consume the key on first use, turning accidental key reuse into a compile-time error. Implement `Drop` with `self.bytes.fill(0); std::hint::black_box(&self.bytes);` to prevent dead-store elimination.",
        ),
        (
            "Migrate a C integer-overflow allocation bug `malloc(n * sizeof(T))` (CWE-190) to safe Rust.",
            "```rust\n#![forbid(unsafe_code)]\n\npub fn alloc_checked(count: usize, elem_size: usize) -> Option<Vec<u8>> {\n    let total = count.checked_mul(elem_size)?;\n    let mut buf = Vec::new();\n    buf.try_reserve_exact(total).ok()?;\n    buf.resize(total, 0);\n    Some(buf)\n}\n```",
        ),
        (
            "Migrate a timing-vulnerable C `memcmp(expected, provided, len) == 0` (CWE-208) to constant-time `#![forbid(unsafe_code)]` Rust.",
            "```rust\n#![forbid(unsafe_code)]\nuse std::hint::black_box;\n\npub fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n    if a.len() != b.len() {\n        return false;\n    }\n    let mut diff: u8 = 0;\n    for (&x, &y) in a.iter().zip(b.iter()) {\n        diff |= x ^ y;\n    }\n    black_box(diff) == 0\n}\n```",
        ),
        (
            "How do you prevent RFC 1035 DNS compression pointer infinite loops (CWE-835) in Rust while matching a Lean 4 termination proof?",
            "Enforce two invariants simultaneously: (1) a strict backward-pointer rule `if target >= offset { return Err(ParseError::CompressionLoop); }`, which makes cycles mathematically impossible, and (2) a decreasing fuel bound `fuel = pkt.len().saturating_add(1)` checked on every loop iteration, matching structural recursion in Lean 4.",
        ),
    ]
    for q, a in curated_patterns:
        pairs.append(
            {
                "messages": [
                    {"role": "system", "content": SYSTEM_RUST},
                    {"role": "user", "content": q},
                    {"role": "assistant", "content": a},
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
        if re.search(r"\bsorry\b", strip_lean_comments(assistant)):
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

    rng = random.Random(42)
    rng.shuffle(all_rows)

    split_idx = max(1, int(len(all_rows) * 0.85))
    train_rows = all_rows[:split_idx]
    valid_rows = all_rows[split_idx:]

    write_jsonl(train_path, train_rows)
    write_jsonl(valid_path, valid_rows)

    print(f"Generated {train_path.relative_to(ROOT)} ({len(train_rows)} rows)")
    print(f"Generated {valid_path.relative_to(ROOT)} ({len(valid_rows)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
