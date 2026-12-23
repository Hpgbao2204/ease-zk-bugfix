pragma circom 2.1.9;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "@openpassport/zk-email-circuits/utils/bytes.circom";

// Focus on the patched statement of VC_AND_DISCLOSE_Aadhaar
// (circuits/circuits/disclose/vc_and_disclose_aadhaar.circom): the age check
// and the last revealed byte, packed by PackBytes(119). The age that
// AgeExtractor computes is an input here; all other revealed bytes are zero.
template MinimumAgeReveal() {
    signal input age;
    signal input minimumAge;
    //Range-check for minimumAge
    component range_check_minimumAge = Num2Bits(7);
    range_check_minimumAge.in <== minimumAge;
    signal revealData[119];
    for (var i = 0; i < 118; i++) {
        revealData[i] <== 0;
    }
    signal isAgeGreaterThanMinimumAge <== GreaterEqThan(7)([age, minimumAge]);
    signal isMinimumAgeValid <== isAgeGreaterThanMinimumAge * minimumAge;
    revealData[118] <== isMinimumAgeValid;

    var revealed_data_packed_chunk_length = computeIntChunkLength(119);
    signal output revealData_packed[revealed_data_packed_chunk_length] <== PackBytes(119)(revealData);
}

component main = MinimumAgeReveal();
