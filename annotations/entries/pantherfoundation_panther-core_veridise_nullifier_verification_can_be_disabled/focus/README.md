Focus pair for ZSwapV1 (circuits/circuits/zSwapV1.circom).
Why: no input exists for the whole swap circuit (about 825,000 constraints), so Phase 1 runs on the patched
statement alone: ForceEqualIfEnabled between the nullifier and its hash. The hash that ZAccountNullifierHasher
computes is an input here. new.circom enables the check by the nullifier instead of the spending key, as in
commit 0082bcf. input.json (equal nullifier and hash, non-zero key) was written for this study.
