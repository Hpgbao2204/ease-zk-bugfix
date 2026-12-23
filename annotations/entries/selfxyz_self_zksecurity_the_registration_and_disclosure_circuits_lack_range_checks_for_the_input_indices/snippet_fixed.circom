pragma circom 2.1.9;

include "circomlib/circuits/comparators.circom";


template SnippetRegisterID {
    signal input dsc_pubKey_offset, dsc_pubKey_actual_size, raw_dsc_actual_length;

    signal output dsc_pubKey_offset_in_range;

    // Fix of commit 49de549 applied to this copy (REGISTER_ID): each index and
    // their sum must fit in 12 bits before the comparison.
    component is_dsc_pk_offset_valid = Num2Bits(12);
    is_dsc_pk_offset_valid.in <== dsc_pubKey_offset;
    component is_dsc_pk_actual_size_valid = Num2Bits(12);
    is_dsc_pk_actual_size_valid.in <== dsc_pubKey_actual_size;
    component is_dsc_pk_offset_plus_actual_size_valid = Num2Bits(12);
    is_dsc_pk_offset_plus_actual_size_valid.in <== dsc_pubKey_offset + dsc_pubKey_actual_size;
    component is_raw_dsc_actual_length_valid = Num2Bits(12);
    is_raw_dsc_actual_length_valid.in <== raw_dsc_actual_length;

    dsc_pubKey_offset_in_range <== LessEqThan(12)([
        dsc_pubKey_offset + dsc_pubKey_actual_size,
        raw_dsc_actual_length
    ]); 
    dsc_pubKey_offset_in_range === 1;
}