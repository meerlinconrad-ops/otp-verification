-- One-Time Pad Verification
-- Ein kleineres Projekt, das DeepMinds Ansatz nachbildet:
-- 1. Algorithmus formal definieren (XOR-basierter OTP)
-- 2. Korrektheit beweisen (dec(enc(m,k),k) = m)
-- 3. Sicherheitseigenschaften beweisen (Perfect Secrecy)
-- 4. Bijektivität zeigen (für festen Schlüssel)
-- 5. Entropie-basierten Beweis führen

import OtpVerification

-- Das Haupttheorem fasst alles zusammen
#check OTP.otp_main
