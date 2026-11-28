/*
 * Legacy C One-Time Pad (EDUCATIONAL / VULNERABLE EXAMPLE — DO NOT USE IN PRODUCTION)
 *
 * Demonstrates four classic C memory & cryptographic vulnerabilities eliminated by
 * the formally specified Rust migration in `../rust/src/lib.rs`:
 *
 *   1. Buffer Overflow (CWE-120): no compile-time length invariant between key, msg, out.
 *   2. Key Reuse / Two-Time Pad (CWE-323): `key` pointer can be reused silently across calls
 *      (proven catastrophic in `src/OtpAttacks.lean::two_time_pad_kpa`).
 *   3. Timing Side-Channel (CWE-208): `memcmp` short-circuits on first differing byte.
 *   4. Unzeroized Secret Memory (CWE-244): key material persists on stack/heap after use.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

void otp_xor_unsafe(const uint8_t *key, const uint8_t *msg, uint8_t *out, size_t len) {
    /* VULN 1: Caller can pass a `key` or `out` buffer shorter than `len` -> UB / OOB read/write. */
    /* VULN 2: `key` is not consumed or invalidated -> easy Two-Time Pad reuse. */
    for (size_t i = 0; i < len; i++) {
        out[i] = key[i] ^ msg[i];
    }
    /* VULN 4: Caller's key buffer is never securely zeroized. */
}

int mac_verify_unsafe(const uint8_t *expected, const uint8_t *provided, size_t len) {
    /* VULN 3: memcmp returns early on mismatch -> timing oracle leaks tag bytes. */
    return memcmp(expected, provided, len) == 0;
}
