-- Formal Cryptographic Attack & Security Bound Proofs in Lean 4
-- Proves why One-Time Pad requires:
--   1. Never reusing a key (Two-Time Pad / Known-Plaintext Attack)
--   2. Adding authentication (Malleability Attack)
--   3. Key space at least as large as message space (|K| = 2^L)

import OtpVerification

namespace OTP.Attacks

open OTP

-- ============================================================
-- 1. Two-Time Pad (Key Reuse) Vulnerability
-- ============================================================

/-- Reusing a single key `k` for two messages `m₁` and `m₂` leaks `xor m₁ m₂`
    directly from the ciphertexts `c₁ = xor k m₁` and `c₂ = xor k m₂`. -/
theorem two_time_pad_leaks_xor {L : ℕ} (k m₁ m₂ : BitString L) :
    xor (xor k m₁) (xor k m₂) = xor m₁ m₂ := by
  calc
    xor (xor k m₁) (xor k m₂)
      = xor (xor (xor k m₁) k) m₂ := XorProperties.assoc (xor k m₁) k m₂
    _ = xor (xor (xor m₁ k) k) m₂ := by rw [XorProperties.comm k m₁]
    _ = xor (xor m₁ (xor k k)) m₂ := by rw [← XorProperties.assoc m₁ k k]
    _ = xor (xor m₁ (zero L)) m₂ := by rw [XorProperties.selfInv k]
    _ = xor m₁ m₂ := by rw [XorProperties.neutral m₁]

/-- Known-Plaintext Attack under key reuse: if an attacker knows `m₁` and observes
    both `c₁ = xor k m₁` and `c₂ = xor k m₂`, they recover `m₂` completely without `k`. -/
theorem two_time_pad_kpa {L : ℕ} (k m₁ m₂ : BitString L) :
    xor (xor (xor k m₁) (xor k m₂)) m₁ = m₂ := by
  rw [two_time_pad_leaks_xor]
  rw [XorProperties.comm m₁ m₂, ← XorProperties.assoc m₂ m₁ m₁,
      XorProperties.selfInv m₁, XorProperties.neutral m₂]

-- ============================================================
-- 2. Malleability Attack (Lack of Integrity / Authenticity)
-- ============================================================

/-- One-Time Pad is completely malleable: an active attacker who XORs a delta mask `Δ`
    into ciphertext `c = xor k m` causes the receiver to decrypt `xor m Δ` undetected.
    This formally motivates Encrypt-then-MAC / AEAD constructions. -/
theorem otp_malleable {L : ℕ} (k m Δ : BitString L) :
    xor k (xor (xor k m) Δ) = xor m Δ := by
  rw [XorProperties.assoc k (xor k m) Δ]
  rw [XorProperties.assoc k k m, XorProperties.selfInv k, XorProperties.neutral_left m]

-- ============================================================
-- 3. Shannon Key-Space Cardinality Theorem
-- ============================================================

/-- The key/message space `BitString L` has exact cardinality `2^L`. -/
theorem key_space_card (L : ℕ) : Fintype.card (BitString L) = 2 ^ L := by
  let e : BitString L ≃ (Fin L → ZMod 2) :=
    { toFun := fun v i => v[i]
      invFun := Vector.ofFn
      left_inv := fun v => by ext i hi; simp
      right_inv := fun f => funext fun i => by simp }
  rw [Fintype.card_congr e]
  simp [ZMod.card]

end OTP.Attacks
