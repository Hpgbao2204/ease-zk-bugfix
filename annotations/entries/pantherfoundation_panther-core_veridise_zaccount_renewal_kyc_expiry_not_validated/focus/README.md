Focus pair for ZAccountRenewalV1 (circuits/circuits/zAccountRenewalV1.circom), step [11.1].
Why: no input exists for the whole renewal circuit (about 190,000 constraints with Merkle proofs and EdDSA
signatures), so Phase 1 runs on the patched statement alone. The vulnerable circuit has no constraint between the
create time and the KYC timestamp, so old.circom only declares the signals; new.circom adds the
LessEqThanWhenEnabled(252) check of commit 0e80fab. input.json (a one-year KYC, renewed after about four months)
was written for this study.
