Reached template: the swap-UTXO branch of ZSwapV1 (circuits/circuits/zSwapV1.circom).
Why: the zkbugs entrypoint is a copy of that branch, so the fixed codebase does not change it.
old.circom is the zkbugs entrypoint as shipped; new.circom is the same file with the diff of
commit 39b770d applied to the copied branch (the swap out-UTXO must be owned by the sender).
