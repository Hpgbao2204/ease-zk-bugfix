pragma circom 2.1.9;

include "circuits/node_modules/circomlib/circuits/comparators.circom";

// Focus on the patched statement of ZSwapV1 (circuits/circuits/zSwapV1.circom):
// the zAccount UTXO nullifier must equal the nullifier hash. The output of
// ZAccountNullifierHasher is an input here (zAccountUtxoInNullifierHash).
template NullifierCheck() {
    signal input zAccountUtxoInNullifier;
    signal input zAccountUtxoInNullifierHash;
    signal input zAccountUtxoInSpendPrivKey;

    component zAccountUtxoInNullifierHasherProver = ForceEqualIfEnabled();
    zAccountUtxoInNullifierHasherProver.in[0] <== zAccountUtxoInNullifier;
    zAccountUtxoInNullifierHasherProver.in[1] <== zAccountUtxoInNullifierHash;
    zAccountUtxoInNullifierHasherProver.enabled <== zAccountUtxoInSpendPrivKey;
}

component main = NullifierCheck();
