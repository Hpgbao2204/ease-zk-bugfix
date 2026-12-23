Reached template: BinaryMerkleRoot of @zk-kit/binary-merkle-root.circom (a dependency).
Why: the fix is a dependency bump in circuits/package.json (commit 8801c6c) to a fork whose
template adds the boolean constraint indices[i] * (1 - indices[i]) === 0; no .circom file of the
repository changes. bmr_vulnerable.circom is the copy that zkbugs ships with the bug;
bmr_fixed.circom is the same copy with that one constraint added, as in the fork's file.
