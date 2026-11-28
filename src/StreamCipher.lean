-- Stream Ciphers and Authenticated Encryption (Encrypt-then-MAC) in Lean 4
-- Extends OTP with PRG-based stream ciphers and formal integrity guarantees.

import OtpVerification
import OtpAttacks

namespace OTP.Authenticated

open OTP

-- ============================================================
-- 1. Stream Cipher (PRG-based keystream)
-- ============================================================

/-- A deterministic stream cipher expands a seed via a PRG into an L-bit keystream
    and XORs it with the plaintext. -/
structure StreamCipher (Seed : Type) (L : ℕ) where
  prg : Seed → BitString L

def StreamCipher.enc {Seed : Type} {L : ℕ} (sc : StreamCipher Seed L)
    (s : Seed) (m : BitString L) : BitString L :=
  xor (sc.prg s) m

def StreamCipher.dec {Seed : Type} {L : ℕ} (sc : StreamCipher Seed L)
    (s : Seed) (c : BitString L) : BitString L :=
  xor (sc.prg s) c

/-- Stream cipher encryption/decryption correctness for any PRG. -/
theorem stream_cipher_correctness {Seed : Type} {L : ℕ}
    (sc : StreamCipher Seed L) (s : Seed) (m : BitString L) :
    sc.dec s (sc.enc s m) = m := by
  unfold StreamCipher.dec StreamCipher.enc
  rw [XorProperties.assoc, XorProperties.selfInv, XorProperties.neutral_left]

/-- Nonce/seed reuse in a stream cipher suffers the exact same Two-Time Pad leak. -/
theorem stream_seed_reuse_leaks_xor {Seed : Type} {L : ℕ}
    (sc : StreamCipher Seed L) (s : Seed) (m₁ m₂ : BitString L) :
    xor (sc.enc s m₁) (sc.enc s m₂) = xor m₁ m₂ := by
  unfold StreamCipher.enc
  exact OTP.Attacks.two_time_pad_leaks_xor (sc.prg s) m₁ m₂

-- ============================================================
-- 2. Message Authentication Code (MAC) & Encrypt-then-MAC (AEAD)
-- ============================================================

/-- Abstract Message Authentication Code with decidable tag equality. -/
structure MAC (Key Msg Tag : Type) [DecidableEq Tag] where
  sign : Key → Msg → Tag

def MAC.verify {Key Msg Tag : Type} [DecidableEq Tag]
    (mac : MAC Key Msg Tag) (k : Key) (m : Msg) (t : Tag) : Bool :=
  decide (mac.sign k m = t)

/-- Encrypt-then-MAC composition over an OTP cipher and a MAC. -/
structure EncryptThenMAC (MacKey Tag : Type) [DecidableEq Tag] (L : ℕ) where
  mac : MAC MacKey (BitString L) Tag

def EncryptThenMAC.enc {MacKey Tag : Type} [DecidableEq Tag] {L : ℕ}
    (etm : EncryptThenMAC MacKey Tag L)
    (ke : BitString L) (km : MacKey) (m : BitString L) : BitString L × Tag :=
  let c := xor ke m
  (c, etm.mac.sign km c)

def EncryptThenMAC.dec {MacKey Tag : Type} [DecidableEq Tag] {L : ℕ}
    (etm : EncryptThenMAC MacKey Tag L)
    (ke : BitString L) (km : MacKey) (ct : BitString L × Tag) : Option (BitString L) :=
  if etm.mac.verify km ct.1 ct.2 then
    some (xor ke ct.1)
  else
    none

/-- Correctness of Encrypt-then-MAC: honest encryption always verifies and decrypts to `m`. -/
theorem etm_correctness {MacKey Tag : Type} [DecidableEq Tag] {L : ℕ}
    (etm : EncryptThenMAC MacKey Tag L)
    (ke : BitString L) (km : MacKey) (m : BitString L) :
    etm.dec ke km (etm.enc ke km m) = some m := by
  unfold EncryptThenMAC.dec EncryptThenMAC.enc MAC.verify
  simp only [decide_true, ↓reduceIte]
  congr 1
  rw [XorProperties.assoc, XorProperties.selfInv, XorProperties.neutral_left]

/-- Integrity rejection: any ciphertext/tag pair whose tag does not match `mac.sign km c`
    is rejected with `none` (mitigating the malleability attack in `OtpAttacks.lean`). -/
theorem etm_rejects_invalid_tag {MacKey Tag : Type} [DecidableEq Tag] {L : ℕ}
    (etm : EncryptThenMAC MacKey Tag L)
    (ke : BitString L) (km : MacKey) (c : BitString L) (t : Tag)
    (h : etm.mac.sign km c ≠ t) :
    etm.dec ke km (c, t) = none := by
  unfold EncryptThenMAC.dec MAC.verify
  simp [h]

end OTP.Authenticated
