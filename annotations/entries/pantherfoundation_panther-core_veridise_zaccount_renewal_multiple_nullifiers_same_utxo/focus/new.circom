pragma circom 2.1.9;

include "circuits/node_modules/circomlib/circuits/poseidon.circom";
include "circuits/node_modules/circomlib/circuits/babyjub.circom";

// Focus on the patched statement of ZAccountRenewalV1
// (circuits/circuits/zAccountRenewalV1.circom, step [7]): the nullifier of the
// spent zAccount UTXO is Poseidon(nullifier private key, UTXO commitment).
// The UTXO commitment binds the nullifier public key; the nullifier itself is
// an output here (in ZAccountRenewalV1 it is a public input forced equal to it).
template RenewalNullifier() {
    signal input zAccountUtxoInNullifierPrivKey;
    signal input zAccountUtxoInNullifierPubKey[2];
    signal input zAccountUtxoInCommitment;
    signal output zAccountUtxoInNullifier;

    // fix of commit b86ea316: the private key must belong to the public key
    component zAccountNullifierPubKeyChecker = BabyPbk();
    zAccountNullifierPubKeyChecker.in <== zAccountUtxoInNullifierPrivKey;
    zAccountNullifierPubKeyChecker.Ax === zAccountUtxoInNullifierPubKey[0];
    zAccountNullifierPubKeyChecker.Ay === zAccountUtxoInNullifierPubKey[1];

    component zAccountUtxoInNullifierHasher = Poseidon(2);
    zAccountUtxoInNullifierHasher.inputs[0] <== zAccountUtxoInNullifierPrivKey;
    zAccountUtxoInNullifierHasher.inputs[1] <== zAccountUtxoInCommitment;
    zAccountUtxoInNullifier <== zAccountUtxoInNullifierHasher.out;
}

component main = RenewalNullifier();
