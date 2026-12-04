//! Minimal zero-dependency WebAssembly FFI shim around the `#![forbid(unsafe_code)]`
//! `otp-verified` crate for the live browser cryptographic security playground.

use otp_verified::{
    decrypt_then_verify, encrypt_then_mac, BitString, OneTimeKey, SimpleKeyedMac,
};

const BLOCK_LEN: usize = 32;
const OUTPUT_CAP: usize = 4096;

static mut IN_A: [u8; BLOCK_LEN] = [0u8; BLOCK_LEN];
static mut IN_B: [u8; BLOCK_LEN] = [0u8; BLOCK_LEN];
static mut KEY: [u8; BLOCK_LEN] = [0u8; BLOCK_LEN];
static mut DELTA: [u8; BLOCK_LEN] = [0u8; BLOCK_LEN];
static mut OUTPUT: [u8; OUTPUT_CAP] = [0u8; OUTPUT_CAP];

#[no_mangle]
pub extern "C" fn in_a_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(IN_A).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn in_b_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(IN_B).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn key_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(KEY).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn delta_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(DELTA).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    core::ptr::addr_of!(OUTPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn block_len() -> usize {
    BLOCK_LEN
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn write_output(s: &str) -> i32 {
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(OUTPUT_CAP);
    // SAFETY: Single-threaded WASM linear memory; JS reads OUTPUT[..return_val] after return.
    unsafe {
        let dst = core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(OUTPUT).cast::<u8>(),
            copy_len,
        );
        dst.copy_from_slice(&bytes[..copy_len]);
    }
    copy_len as i32
}

/// Demonstrates `OtpAttacks.two_time_pad_leaks_xor` and `two_time_pad_kpa` using `otp_verified::BitString<32>`.
#[no_mangle]
pub extern "C" fn run_two_time_pad_wasm() -> i32 {
    // SAFETY: Single-threaded WASM linear memory; JS writes 32-byte inputs before calling.
    let (m1_arr, m2_arr, k_arr) = unsafe { (IN_A, IN_B, KEY) };
    let m1 = BitString::new(m1_arr);
    let m2 = BitString::new(m2_arr);
    let k = BitString::new(k_arr);

    let c1 = k.xor(&m1);
    let c2 = k.xor(&m2);
    let leak = c1.xor(&c2);
    let recovered = leak.xor(&m1);
    let recovered_str = String::from_utf8_lossy(recovered.as_bytes());
    let matches_m2 = recovered == m2;

    let json = format!(
        "{{\"c1_hex\":\"{}\",\"c2_hex\":\"{}\",\"leak_hex\":\"{}\",\"recovered_hex\":\"{}\",\"recovered_utf8\":\"{}\",\"matches_m2\":{}}}",
        to_hex(c1.as_bytes()),
        to_hex(c2.as_bytes()),
        to_hex(leak.as_bytes()),
        to_hex(recovered.as_bytes()),
        json_escape(recovered_str.trim_end_matches('\0')),
        matches_m2
    );
    write_output(&json)
}

/// Demonstrates unauthenticated OTP bit-flipping malleability (`otp_malleable`) vs.
/// constant-time Encrypt-then-MAC (`etm_rejects_invalid_tag`) with affine `OneTimeKey<32>`.
#[no_mangle]
pub extern "C" fn run_etm_tamper_wasm() -> i32 {
    // SAFETY: Single-threaded WASM linear memory; JS writes 32-byte inputs before calling.
    let (msg_arr, k_arr, delta_arr) = unsafe { (IN_A, KEY, DELTA) };
    let msg = BitString::new(msg_arr);
    let delta = BitString::new(delta_arr);

    // 1. Unauthenticated OTP: bit-flipping ciphertext silently flips plaintext
    let unauth_ct = OneTimeKey::from_bytes(k_arr).encrypt(&msg);
    let unauth_tampered = unauth_ct.xor(&delta);
    let unauth_decrypted = OneTimeKey::from_bytes(k_arr).decrypt(&unauth_tampered);
    let unauth_utf8 = String::from_utf8_lossy(unauth_decrypted.as_bytes());

    // 2. Authenticated Encrypt-then-MAC: affine OneTimeKey + SimpleKeyedMac + constant-time ct_eq
    let mac = SimpleKeyedMac::new([0x5A; 32]);
    let auth_ct = encrypt_then_mac(OneTimeKey::from_bytes(k_arr), &mac, &msg);
    let valid_ok = decrypt_then_verify(OneTimeKey::from_bytes(k_arr), &mac, &auth_ct) == Some(msg);

    let mut forged = auth_ct;
    forged.ciphertext = forged.ciphertext.xor(&delta);
    let forged_rejected =
        decrypt_then_verify(OneTimeKey::from_bytes(k_arr), &mac, &forged).is_none();

    let json = format!(
        "{{\"ct_hex\":\"{}\",\"tag_hex\":\"{}\",\"unauth_forged_utf8\":\"{}\",\"etm_valid_ok\":{},\"etm_forged_rejected\":{}}}",
        to_hex(auth_ct.ciphertext.as_bytes()),
        to_hex(&auth_ct.tag),
        json_escape(unauth_utf8.trim_end_matches('\0')),
        valid_ok,
        forged_rejected
    );
    write_output(&json)
}
