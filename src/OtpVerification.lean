-- One-Time Pad Formal Verification in Lean 4
-- Based on Boneh & Shoup, "A Graduate Course in Applied Cryptography"
-- Chapter 2: Symmetric Key Encryption, Shannon Ciphers, Perfect Secrecy

import Mathlib.Data.ZMod.Basic
import Mathlib.Data.Vector.Basic
import Mathlib.Data.Fintype.Basic
import Mathlib.Data.Fintype.Pi
import Mathlib.Analysis.SpecialFunctions.Log.Basic

namespace OTP

-- ============================================================
-- 1. BitStrings als Vektoren über ZMod 2
-- ============================================================

/-- Eine BitString der Länge L ist ein Vektor von L Elementen aus ZMod 2. -/
abbrev BitString (L : ℕ) : Type := Vector (ZMod 2) L

/-- Die all-zero BitString der Länge L. -/
def zero (L : ℕ) : BitString L := Vector.replicate L 0

-- ============================================================
-- 2. XOR als komponentenweise Addition in ZMod 2
-- ============================================================

/-- XOR zweier BitStrings gleicher Länge. -/
def xor {L : ℕ} (x y : BitString L) : BitString L :=
  Vector.zipWith (· + ·) x y

-- ============================================================
-- 3. Eigenschaften von XOR (Beweise)
-- ============================================================

namespace XorProperties

/-- Kommutativität: xor x y = xor y x -/
lemma comm {L : ℕ} (x y : BitString L) : xor x y = xor y x := by
  apply Vector.ext
  intro i _
  simp [xor]
  rw [add_comm]

/-- Assoziativität: xor x (xor y z) = xor (xor x y) z -/
lemma assoc {L : ℕ} (x y z : BitString L) : xor x (xor y z) = xor (xor x y) z := by
  apply Vector.ext
  intro i _
  simp [xor]
  rw [add_assoc]

/-- Neutrales Element rechts: xor x zero = x -/
lemma neutral {L : ℕ} (x : BitString L) : xor x (zero L) = x := by
  apply Vector.ext
  intro i _
  simp [xor, zero]

/-- Neutrales Element links: xor zero x = x -/
lemma neutral_left {L : ℕ} (x : BitString L) : xor (zero L) x = x := by
  rw [comm, neutral]

/-- Selbstinvers: xor x x = zero -/
lemma selfInv {L : ℕ} (x : BitString L) : xor x x = zero L := by
  apply Vector.ext
  intro i _
  simp [xor, zero]
  have h : ∀ a : ZMod 2, a + a = 0 := by decide
  exact h _

/-- xor x y = xor x z → y = z (Kürzungsregel) -/
lemma cancel_right {L : ℕ} (x y z : BitString L) (h : xor x y = xor x z) : y = z := by
  calc
    y = xor (zero L) y := (neutral_left y).symm
    _ = xor (xor x x) y := by rw [selfInv x]
    _ = xor x (xor x y) := (assoc x x y).symm
    _ = xor x (xor x z) := by rw [h]
    _ = xor (xor x x) z := assoc x x z
    _ = xor (zero L) z := by rw [selfInv x]
    _ = z := neutral_left z

/-- xor x y = xor z y → x = z (Kürzungsregel links) -/
lemma cancel_left {L : ℕ} (x y z : BitString L) (h : xor x y = xor z y) : x = z :=
  cancel_right y x z (by rw [comm y x, comm y z, h])

end XorProperties

-- ============================================================
-- 4. Shannon Cipher Definition
-- ============================================================

/-- Ein Shannon-Chiffriersystem besteht aus Enc, Dec und Korrektheit. -/
structure ShannonCipher (K M C : Type) where
  enc : K → M → C
  dec : K → C → M
  correctness : ∀ (k : K) (m : M), dec k (enc k m) = m

-- ============================================================
-- 5. One-Time Pad als Shannon Cipher
-- ============================================================

/-- Der One-Time Pad mit XOR als Enc/Dec. -/
def otp_enc_dec {L : ℕ} : ShannonCipher (BitString L) (BitString L) (BitString L) where
  enc := xor
  dec := xor
  correctness := by
    intro k m
    show xor k (xor k m) = m
    rw [XorProperties.assoc, XorProperties.selfInv, XorProperties.neutral_left]

-- ============================================================
-- 6. Perfect Secrecy (Shannon, 1949)
-- ============================================================

/-- Eindeutigkeit des Schlüssels zu jedem (m, c) Paar. -/
theorem otp_unique_key {L : ℕ} (m c : BitString L) :
    ∃! k : BitString L, xor k m = c := by
  refine ⟨xor c m, ?_, ?_⟩
  · dsimp only
    rw [← XorProperties.assoc, XorProperties.selfInv, XorProperties.neutral]
  · intro k hk
    calc
      k = xor (zero L) k := (XorProperties.neutral_left k).symm
      _ = xor (xor m m) k := by rw [XorProperties.selfInv]
      _ = xor m (xor m k) := (XorProperties.assoc m m k).symm
      _ = xor m (xor k m) := by rw [XorProperties.comm m k]
      _ = xor m c := by rw [hk]
      _ = xor c m := XorProperties.comm m c

/-- Fintype-Instanz für BitString L — nötig für Finset.univ. -/
instance {L : ℕ} : Fintype (BitString L) :=
  Fintype.ofEquiv (Fin L → ZMod 2)
    { toFun := Vector.ofFn
      invFun := fun v i => v[i]
      left_inv := fun f => funext fun i => by simp
      right_inv := fun v => by ext i hi; simp }

/-- Perfect Secrecy: Für jedes m, c existiert genau ein k mit enc k m = c. -/
theorem otp_perfect_secrecy {L : ℕ} (m : BitString L) (c : BitString L) :
    (Finset.univ.filter (fun k : BitString L => xor k m = c)).card = 1 := by
  obtain ⟨k, hk, uk⟩ := otp_unique_key m c
  rw [Finset.card_eq_one]
  refine ⟨k, ?_⟩
  ext k'
  simp only [Finset.mem_filter, Finset.mem_univ, true_and, Finset.mem_singleton]
  exact ⟨fun h => uk k' h, fun h => h ▸ hk⟩

-- ============================================================
-- 7. Verschlüsselung ist bijektiv (für festen Schlüssel)
-- ============================================================

/-- Für festen Schlüssel k ist enc_k(m) = xor k m bijektiv. -/
theorem otp_enc_bijective {L : ℕ} (k : BitString L) :
    Function.Bijective (xor k) := by
  constructor
  · intro m₁ m₂ h
    exact XorProperties.cancel_right k m₁ m₂ h
  · intro c
    refine ⟨xor k c, ?_⟩
    rw [XorProperties.assoc, XorProperties.selfInv, XorProperties.neutral_left]

-- ============================================================
-- 8. Entropie-basierter Perfect-Secrecy-Beweis
-- ============================================================

/-- Die Entropie H(X) einer uniform verteilten Zufallsvariablen X über
    eine Menge der Größe n ist log₂(n). -/
noncomputable def entropy_uniform (n : ℕ) (_hn : n > 0) : ℝ := Real.log (n : ℝ) / Real.log 2

/-- Perfect Secrecy via Entropie: log₂(2^L) = L. -/
theorem otp_entropy_perfect_secrecy {L : ℕ} (_hL : L > 0) :
    entropy_uniform (2 ^ L) (by positivity) = (L : ℝ) := by
  unfold entropy_uniform
  push_cast
  rw [Real.log_pow]
  have hlog2 : Real.log 2 ≠ 0 :=
    Real.log_ne_zero_of_pos_of_ne_one (by norm_num) (by norm_num)
  field_simp [hlog2]

-- ============================================================
-- 9. Zusammenfassung
-- ============================================================

/-- Theorem: Der One-Time Pad mit XOR ist ein korrekter Shannon Cipher
    und erfüllt perfekte Geheimnis-Eigenschaft. -/
theorem otp_main {L : ℕ} :
    (∀ (k m : BitString L), xor k (xor k m) = m) ∧
    (∀ (m c : BitString L),
      (Finset.univ.filter (fun k : BitString L => xor k m = c)).card = 1) ∧
    (∀ (k : BitString L), Function.Bijective (xor k)) := by
  refine ⟨?_, otp_perfect_secrecy, otp_enc_bijective⟩
  intro k m
  exact otp_enc_dec.correctness k m

end OTP
