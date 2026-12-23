Focus pair for ZkTransaction (packages/circuits/lib/zk_transaction.circom).
Why: no shipped input covers the whole transaction circuit (it needs Merkle proofs and EdDSA signatures), so Phase 1
runs on the patched statement alone: the ERC20 zero-sum proof for two spent and two new notes. new.circom adds
round 2 of commit 30a1991 (sums checked for every token address of the new notes). input.json (token 7: 5+3 in,
4+4 out) was written for this study.
