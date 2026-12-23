Reached template: G1Add (circuits/bls.circom), the caller named in the report.
Why: zkbugs links no fix commit and its entrypoint instantiates EllipticCurveAddUnequal alone, which the fix
does not change; the fix (cebd239, "Dev protocol (#141)") makes G1Add call EllipticCurveAdd, which handles
equal points and the point at infinity. entry.circom compiles G1Add against both codebases.
input.json adds a point P (the zkbugs input) to 2P, both on BLS12-381 G1, computed for this study.
The output bit is renamed out_bit -> outBit by the fix; report_attacks.json maps the names.
The report's attack (pubkey2 = pubkey1) is listed under "reject".
