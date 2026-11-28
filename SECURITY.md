# Security Policy

## Scope

This repository provides:
- **Formally verified Lean 4 cryptographic models & security proofs** (`src/*.lean`)
- **Memory-safe Rust reference implementations** (`rust/src/lib.rs`)
- **Intentionally vulnerable legacy C code** (`c-legacy/otp_vulnerable.c`) strictly for educational C-to-Rust migration demonstrations
- **Local-AI proof-search & LoRA post-training pipelines** (`scripts/`, `lora/`)

> **Note:** `SimpleKeyedMac` in `rust/src/lib.rs` is a zero-dependency educational MAC for testing the Encrypt-then-MAC composition. For production cryptography, implement the `Mac` trait with a standard primitive such as HMAC-SHA256 or Poly1305.

## Reporting a Vulnerability

If you discover a soundness flaw in a Lean 4 proof, a side-channel or memory-safety issue in the Rust crate, or a security issue in the tooling, please open a private GitHub Security Advisory or contact the maintainer via GitHub (`@meerlinconrad-ops`).
