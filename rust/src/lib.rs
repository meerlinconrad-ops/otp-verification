//! # `otp-verified`
//!
//! Memory-safe, `#![forbid(unsafe_code)]` Rust implementation corresponding to the
//! Lean 4 formal specifications in `src/OtpVerification.lean`, `src/OtpAttacks.lean`,
//! and `src/StreamCipher.lean`.
//!
//! ## Security Invariants Enforced at Compile Time & Runtime
//! 1. **Length Safety (`BitString<const L: usize>`)**: Mirrors Lean's `Vector (ZMod 2) L`.
//!    Eliminates CWE-120 buffer overflows at compile time.
//! 2. **Affine Single-Use Keys (`OneTimeKey<const L: usize>`)**: `encrypt` and `decrypt`
//!    consume `self` by value (`!Copy`, `!Clone`), making the Two-Time Pad vulnerability
//!    (`OtpAttacks.two_time_pad_kpa`) impossible to trigger accidentally in safe Rust.
//! 3. **Zeroize on Drop**: Key bytes are overwritten with `0` via `std::hint::black_box`
//!    when `OneTimeKey` is dropped (mitigating CWE-244).
//! 4. **Constant-Time Tag Comparison (`ct_eq`)**: Prevents timing side-channels (CWE-208)
//!    during Encrypt-then-MAC verification (`StreamCipher.etm_rejects_invalid_tag`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::hint::black_box;

/// Fixed-length byte string mirroring Lean 4's `BitString L`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitString<const L: usize>([u8; L]);

impl<const L: usize> BitString<L> {
    /// Creates a `BitString` from a fixed-size byte array.
    pub const fn new(bytes: [u8; L]) -> Self {
        Self(bytes)
    }

    /// All-zero `BitString`, mirroring Lean's `OTP.zero L`.
    pub const fn zero() -> Self {
        Self([0u8; L])
    }

    /// Returns a reference to the underlying bytes.
    pub const fn as_bytes(&self) -> &[u8; L] {
        &self.0
    }

    /// Component-wise XOR, mirroring Lean's `OTP.xor`.
    pub fn xor(&self, other: &Self) -> Self {
        let mut out = [0u8; L];
        for ((dst, &a), &b) in out.iter_mut().zip(&self.0).zip(&other.0) {
            *dst = a ^ b;
        }
        Self(out)
    }
}

/// A single-use One-Time Pad key (`!Copy`, `!Clone`) that zeroizes itself on drop.
///
/// Consuming `self` by value prevents key reuse (Two-Time Pad) at compile time.
pub struct OneTimeKey<const L: usize> {
    bytes: [u8; L],
}

impl<const L: usize> OneTimeKey<L> {
    /// Wraps raw key material into a single-use `OneTimeKey`.
    pub const fn from_bytes(bytes: [u8; L]) -> Self {
        Self { bytes }
    }

    /// Encrypts `msg` and **consumes** the key so it cannot be reused.
    pub fn encrypt(self, msg: &BitString<L>) -> BitString<L> {
        BitString::new(self.bytes).xor(msg)
    }

    /// Decrypts `ciphertext` and **consumes** the key.
    pub fn decrypt(self, ciphertext: &BitString<L>) -> BitString<L> {
        BitString::new(self.bytes).xor(ciphertext)
    }
}

impl<const L: usize> Drop for OneTimeKey<L> {
    fn drop(&mut self) {
        for b in &mut self.bytes {
            *b = 0;
        }
        // Prevent the compiler from optimizing away the dead store.
        black_box(&self.bytes);
    }
}

/// Constant-time byte-slice equality (mitigates CWE-208 timing side-channels).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Minimal keyed MAC trait corresponding to Lean's `OTP.Authenticated.MAC`.
pub trait Mac<const L: usize, const T: usize> {
    /// Computes an authentication tag over `msg`.
    fn sign(&self, msg: &BitString<L>) -> [u8; T];

    /// Verifies `tag` over `msg` in constant time.
    fn verify(&self, msg: &BitString<L>, tag: &[u8; T]) -> bool {
        let expected = self.sign(msg);
        ct_eq(&expected, tag)
    }
}

/// Educational keyed FNV-1a-style 64-bit MAC for self-contained, zero-dependency testing.
/// Note: For production systems, plug in HMAC-SHA256 or Poly1305 implementing [`Mac`].
pub struct SimpleKeyedMac {
    key: [u8; 32],
}

impl SimpleKeyedMac {
    /// Creates a new `SimpleKeyedMac` with a 256-bit key.
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
}

impl Drop for SimpleKeyedMac {
    fn drop(&mut self) {
        for b in &mut self.key {
            *b = 0;
        }
        black_box(&self.key);
    }
}

impl<const L: usize> Mac<L, 8> for SimpleKeyedMac {
    fn sign(&self, msg: &BitString<L>) -> [u8; 8] {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0100_0000_01b3;
        let mut h = FNV_OFFSET;
        for &b in &self.key {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        for &b in msg.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h.to_le_bytes()
    }
}

/// Authenticated ciphertext produced by [`encrypt_then_mac`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedCiphertext<const L: usize, const T: usize> {
    /// The XOR-encrypted ciphertext.
    pub ciphertext: BitString<L>,
    /// The MAC tag computed over `ciphertext`.
    pub tag: [u8; T],
}

/// Encrypt-then-MAC encryption mirroring `OTP.Authenticated.EncryptThenMAC.enc`.
pub fn encrypt_then_mac<M: Mac<L, T>, const L: usize, const T: usize>(
    key: OneTimeKey<L>,
    mac: &M,
    plaintext: &BitString<L>,
) -> AuthenticatedCiphertext<L, T> {
    let ciphertext = key.encrypt(plaintext);
    let tag = mac.sign(&ciphertext);
    AuthenticatedCiphertext { ciphertext, tag }
}

/// Encrypt-then-MAC decryption mirroring `OTP.Authenticated.EncryptThenMAC.dec`.
///
/// Verifies the tag in constant time before decrypting and returns `None` on forgery.
pub fn decrypt_then_verify<M: Mac<L, T>, const L: usize, const T: usize>(
    key: OneTimeKey<L>,
    mac: &M,
    ct: &AuthenticatedCiphertext<L, T>,
) -> Option<BitString<L>> {
    if mac.verify(&ct.ciphertext, &ct.tag) {
        Some(key.decrypt(&ct.ciphertext))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_algebraic_properties_match_lean() {
        let a = BitString::new([0xAA, 0x55, 0x0F, 0xF0]);
        let b = BitString::new([0x12, 0x34, 0x56, 0x78]);
        let c = BitString::new([0x9A, 0xBC, 0xDE, 0x01]);
        let z = BitString::zero();

        // XorProperties.comm
        assert_eq!(a.xor(&b), b.xor(&a));
        // XorProperties.assoc
        assert_eq!(a.xor(&b.xor(&c)), a.xor(&b).xor(&c));
        // XorProperties.neutral & neutral_left
        assert_eq!(a.xor(&z), a);
        assert_eq!(z.xor(&a), a);
        // XorProperties.selfInv
        assert_eq!(a.xor(&a), z);
    }

    #[test]
    fn otp_correctness_matches_lean() {
        let raw_key = [0xDE, 0xAD, 0xBE, 0xEF];
        let msg = BitString::new([0x48, 0x49, 0x21, 0x00]);

        let ct = OneTimeKey::from_bytes(raw_key).encrypt(&msg);
        let pt = OneTimeKey::from_bytes(raw_key).decrypt(&ct);
        assert_eq!(pt, msg);
    }

    #[test]
    fn two_time_pad_attack_matches_lean_proof() {
        let k = BitString::new([0xCA, 0xFE, 0xBA, 0xBE]);
        let m1 = BitString::new([0x11, 0x22, 0x33, 0x44]);
        let m2 = BitString::new([0x55, 0x66, 0x77, 0x88]);

        let c1 = k.xor(&m1);
        let c2 = k.xor(&m2);

        // two_time_pad_leaks_xor
        assert_eq!(c1.xor(&c2), m1.xor(&m2));
        // two_time_pad_kpa
        assert_eq!(c1.xor(&c2).xor(&m1), m2);
    }

    #[test]
    fn malleability_attack_and_etm_defense_match_lean() {
        let raw_key = [0x13, 0x37, 0x42, 0x99];
        let msg = BitString::new([0x10, 0x20, 0x30, 0x40]);
        let delta = BitString::new([0x01, 0x00, 0x00, 0xFF]);

        // Unauthenticated OTP is malleable (otp_malleable)
        let ct = OneTimeKey::from_bytes(raw_key).encrypt(&msg);
        let tampered = ct.xor(&delta);
        assert_eq!(
            OneTimeKey::from_bytes(raw_key).decrypt(&tampered),
            msg.xor(&delta)
        );

        // Encrypt-then-MAC rejects tampered ciphertext (etm_rejects_invalid_tag)
        let mac = SimpleKeyedMac::new([0x5A; 32]);
        let auth_ct = encrypt_then_mac(OneTimeKey::from_bytes(raw_key), &mac, &msg);
        assert_eq!(
            decrypt_then_verify(OneTimeKey::from_bytes(raw_key), &mac, &auth_ct),
            Some(msg)
        );

        let mut forged = auth_ct;
        forged.ciphertext = forged.ciphertext.xor(&delta);
        assert_eq!(
            decrypt_then_verify(OneTimeKey::from_bytes(raw_key), &mac, &forged),
            None
        );
    }

    #[test]
    fn constant_time_equality() {
        assert!(ct_eq(b"verified", b"verified"));
        assert!(!ct_eq(b"verified", b"verifieX"));
        assert!(!ct_eq(b"short", b"longer"));
    }
}
