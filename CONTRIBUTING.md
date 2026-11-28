# Contributing to `otp-verification`

Contributions that strengthen formal cybersecurity guarantees, expand C-to-Rust migrations, or improve local-AI formal verification are welcome.

## High-Impact Contribution Areas

1. **Lean 4 Cryptographic Proofs (`src/`)**
   - Add new primitives (PRGs, PRFs, Block Ciphers, CBC/CTR modes, Merkle-Damgård, AEAD).
   - Every PR **must** compile with `lake build` and contain **zero `sorry` and zero custom `axiom`**.
2. **C-to-Rust Security Migrations (`c-legacy/` → `rust/`)**
   - Pair each vulnerable C example (with CWE IDs) with a `#![forbid(unsafe_code)]` Rust equivalent.
   - All Rust code must pass `cargo test` and `cargo clippy --all-targets -- -D warnings`.
3. **Local-AI & LoRA Post-Training (`scripts/`, `lora/`)**
   - Run `python3 scripts/extract_lora_dataset.py && python3 scripts/extract_lora_dataset.py --validate` after adding new verified proofs or Rust migrations.

## Verification Checklist Before Opening a PR

```bash
# 1. Verify all Lean 4 proofs
lake build OtpVerification OtpAttacks StreamCipher

# 2. Verify Rust crate (tests + strict clippy + docs)
cd rust && cargo test && cargo clippy --all-targets -- -D warnings && cargo doc --no-deps

# 3. Regenerate & validate LoRA JSONL dataset
cd .. && python3 scripts/extract_lora_dataset.py && python3 scripts/extract_lora_dataset.py --validate
```
