Focus pair for VC_AND_DISCLOSE_Aadhaar (circuits/circuits/disclose/vc_and_disclose_aadhaar.circom).
Why: no input exists for the whole circuit (it needs a signed Aadhaar QR code), so Phase 1 runs on the patched
statement alone: GreaterEqThan(7) on (age, minimumAge), the product written into the last revealed byte, and
PackBytes(119). The age that AgeExtractor computes is an input here. new.circom adds the Num2Bits(7) check of
commit 285f0a9. input.json (age 30, minimum age 18) was written for this study.
