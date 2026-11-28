import Lake.DSL

open Lake DSL

package "otp-verification" where
  leanOptions := #[
    ⟨`pp.unicode.fun, true⟩
  ]

require mathlib from git "https://github.com/leanprover-community/mathlib4.git" @ "tags/v4.35.0"

lean_lib OtpVerification where
  srcDir := "src"

lean_lib OtpAttacks where
  srcDir := "src"

lean_lib StreamCipher where
  srcDir := "src"
