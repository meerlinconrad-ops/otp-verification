# 🔐 `otp-verification` — Formally Verified Cryptography (Lean 4) + Memory-Safe Rust Migration + Local-AI LoRA Flywheel

[![CI](https://github.com/meerlinconrad-ops/otp-verification/actions/workflows/ci.yml/badge.svg)](https://github.com/meerlinconrad-ops/otp-verification/actions/workflows/ci.yml)
[![Live WASM Playground](https://img.shields.io/badge/Live_Demo-WASM_Crypto_Playground-38bdf8.svg)](https://meerlinconrad-ops.github.io/otp-verification/)
[![Lean 4](https://img.shields.io/badge/Lean-4.35.0-blue.svg)](https://lean-lang.org/)
[![Rust](https://img.shields.io/badge/Rust-forbid(unsafe__code)-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Machine-checked cryptographic proofs in Lean 4, translated into `#![forbid(unsafe_code)]` Rust that enforces security invariants at compile time — paired with a local-AI proof-search & LoRA post-training pipeline and a [Live Rust-to-WASM Browser Playground](https://meerlinconrad-ops.github.io/otp-verification/).**

---

## 🌐 Live Browser Crypto Playground (Rust → WebAssembly)

Test **Two-Time Pad Key-Reuse Attacks (`CWE-323`)** and **Bit-Flipping Malleability vs. Constant-Time Encrypt-then-MAC (`CWE-208`)** directly in your browser using the compiled `otp-verified` Rust crate:

👉 **[Launch `otp-verification` Live WASM Playground](https://meerlinconrad-ops.github.io/otp-verification/)**

---

## Why This Project Exists

Modern cybersecurity suffers from three disconnected silos:
1. **Formal proofs** stay trapped in academic papers instead of shaping production APIs.
2. **Legacy C cryptography** leaks keys and memory through buffer overflows, key reuse, and timing side-channels.
3. **AI coding assistants** hallucinate subtle crypto bugs because they are rarely post-trained on compiler-verified proofs and memory-safe migrations.

`otp-verification` bridges all three in one reproducible, open-source stack:

```mermaid
flowchart LR
    A["Lean 4 Formal Proofs<br/>(0 sorry, Mathlib v4.35)"] --> B["Rust `#![forbid(unsafe_code)]`<br/>Affine Single-Use Keys & Constant-Time MAC"]
    C["Legacy Vulnerable C<br/>(CWE-120, 208, 244, 323)"] --> B
    A --> D["LoRA Dataset Extractor<br/>(ChatML JSONL)"]
    B --> D
    D --> E["LoRA Post-Training<br/>(Apple Silicon MLX & CUDA TRL)"]
    E --> F["Local-AI Proof Loop<br/>(llama-server / Ollama -> lake build)"]
    F --> A
```

---

## 1. Formally Verified Cryptography (Lean 4, 0 `sorry`)

Built on **Lean 4.35.0** and **Mathlib**, inspired by Boneh & Shoup's *A Graduate Course in Applied Cryptography*:

| Module | Theorems Proven | Security Meaning |
|---|---|---|
| [`src/OtpVerification.lean`](src/OtpVerification.lean) | `XorProperties.{comm, assoc, neutral, neutral_left, selfInv, cancel_right, cancel_left}`, `otp_enc_dec`, `otp_unique_key`, `otp_perfect_secrecy`, `otp_enc_bijective`, `otp_entropy_perfect_secrecy`, `otp_main` | Shannon Perfect Secrecy: for every `(m, c)` there exists a unique key `k` with `enc k m = c`, bijectivity for fixed `k`, and `H(K) = log₂(2^L) = L`. |
| [`src/OtpAttacks.lean`](src/OtpAttacks.lean) | `two_time_pad_leaks_xor`, `two_time_pad_kpa`, `otp_malleable`, `key_space_card` | Formal proofs of **Two-Time Pad** (key reuse leaks `m₁ ⊕ m₂` and full plaintext under KPA), **Malleability** (bit-flipping `c ⊕ Δ` decrypts to `m ⊕ Δ`), and `|K| = 2^L`. |
| [`src/StreamCipher.lean`](src/StreamCipher.lean) | `stream_cipher_correctness`, `stream_seed_reuse_leaks_xor`, `etm_correctness`, `etm_rejects_invalid_tag` | PRG-based Stream Ciphers + **Encrypt-then-MAC (AEAD)** proving that forged ciphertexts are rejected with `none`. |

```bash
# Verify every theorem from scratch (zero sorry, zero custom axioms)
lake build OtpVerification OtpAttacks StreamCipher
```

---

## 2. C-to-Rust Security Migration (`c-legacy/` → `rust/`)

We pair a classic vulnerable C implementation ([`c-legacy/otp_vulnerable.c`](c-legacy/otp_vulnerable.c)) with a zero-dependency, `#![forbid(unsafe_code)]` Rust crate ([`rust/src/lib.rs`](rust/src/lib.rs)):

| Vulnerability (CWE) | Legacy C (`c-legacy/otp_vulnerable.c`) | Verified Rust (`rust/src/lib.rs`) |
|---|---|---|
| **Buffer Overflow (CWE-120)** | Raw pointers + unchecked `size_t len` | Const-generic `BitString<const L: usize>` checked at compile time |
| **Key Reuse / Two-Time Pad (CWE-323)** | `const uint8_t *key` silently reusable | Affine `OneTimeKey<L>` (`!Copy`, `!Clone`) **consumed by value** on `encrypt(self)` |
| **Timing Side-Channel (CWE-208)** | Short-circuiting `memcmp` | Constant-time `ct_eq` with `std::hint::black_box` |
| **Unzeroized Secrets (CWE-244)** | Key material lingers on stack/heap | `Drop` overwrites key bytes with `0` + `black_box` |

```bash
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

---

## 3. Local-AI Proof Loop & LoRA Post-Training (`scripts/`, `lora/`)

Turn local hardware (e.g., Apple Silicon M1/M2/M3/M4 Max or a single consumer GPU) into a **self-improving formal-verification flywheel** with zero cloud API costs:

### A. Extract & Validate Verified LoRA Dataset (ChatML JSONL)
```bash
python3 scripts/extract_lora_dataset.py
python3 scripts/extract_lora_dataset.py --validate
```
Generates `lora/data/train.jsonl` and `lora/data/valid.jsonl` directly from verified Lean 4 theorems and C-to-Rust migrations (rejecting any file containing `sorry`).

### B. Run the Local-AI Compiler-Guided Proof Loop (`llama-server` / Ollama)
```bash
# Start any local OpenAI-compatible server (e.g., llama-server with Qwen2.5-Coder or Gemma 4)
llama-server -m ~/Models/Qwen2.5-Coder-32B-Instruct-Q4_K_M.gguf --port 8080

# Let the local model prove `sorry` targets and verify against `lake build`
python3 scripts/local_lean_loop.py \
  --file src/OtpAttacks.lean \
  --target OtpAttacks \
  --endpoint http://127.0.0.1:8080/v1 \
  --max-iters 5
```
Every compiler-verified proof is automatically appended to `lora/data/synthetic_verified.jsonl` for the next LoRA post-training round (Expert Iteration).

### C. LoRA Post-Training
- **Apple Silicon (`mlx-lm`)**:
  ```bash
  pip install mlx-lm
  bash lora/train_mlx_lora.sh
  ```
- **CUDA / PyTorch (`transformers` + `peft` + `trl`)**:
  ```bash
  python3 lora/train_trl_lora.py --model Qwen/Qwen2.5-Coder-7B-Instruct
  ```

---

## Roadmap

- [x] Lean 4 One-Time Pad, Perfect Secrecy & Entropy proofs (`OtpVerification.lean`)
- [x] Lean 4 Two-Time Pad, Malleability & Key-Space Cardinality proofs (`OtpAttacks.lean`)
- [x] Lean 4 Stream Cipher & Encrypt-then-MAC integrity proofs (`StreamCipher.lean`)
- [x] C-to-Rust `#![forbid(unsafe_code)]` migration with affine single-use keys & constant-time MAC
- [x] Local-AI proof-search loop + MLX / TRL LoRA post-training pipeline
- [ ] Lean 4 formalization of CPA-secure CTR mode & HMAC-SHA256
- [ ] Automated Lean-to-Rust property-test vector generator
- [ ] Publish pre-trained open-weight LoRA adapter (`lean4-rust-crypto-lora`) on Hugging Face

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). PRs for new Lean 4 security proofs, C-to-Rust migrations, and verified LoRA pairs are welcome!
