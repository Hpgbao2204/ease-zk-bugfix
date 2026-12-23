pragma circom 2.0.0;

include "packages/circuits/lib/erc20_sum.circom";

// Focus on the patched statement of ZkTransaction
// (packages/circuits/lib/zk_transaction.circom): the zero-sum proof of
// ERC20 amounts between spent and new notes, for two inputs and two outputs.
template ERC20ZeroSum(n_i, n_o) {
    signal input spending_note_token_addr[n_i];
    signal input spending_note_erc20[n_i];
    signal input new_note_token_addr[n_o];
    signal input new_note_erc20[n_o];

    /// Zero sum proof of ERC20: round 1 - check every token addresses in input notes
    component inflow_erc20_1[n_i];
    component outflow_erc20_1[n_i];
    for (var i = 0; i <n_i; i++) {
        inflow_erc20_1[i] = ERC20Sum(n_i);
        outflow_erc20_1[i] = ERC20Sum(n_o);
        inflow_erc20_1[i].addr <== spending_note_token_addr[i];
        outflow_erc20_1[i].addr <== spending_note_token_addr[i];
        for (var j = 0; j <n_i; j++) {
            inflow_erc20_1[i].note_addr[j] <== spending_note_token_addr[j];
            inflow_erc20_1[i].note_amount[j] <== spending_note_erc20[j];
        }
        for (var j = 0; j <n_o; j++) {
            outflow_erc20_1[i].note_addr[j] <== new_note_token_addr[j];
            outflow_erc20_1[i].note_amount[j] <== new_note_erc20[j];
        }
        inflow_erc20_1[i].out === outflow_erc20_1[i].out;
    }
    /// Zero sum proof of ERC20: round 2- check every token addresses in output notes
    component inflow_erc20_2[n_o];
    component outflow_erc20_2[n_o];
    for (var i = 0; i <n_o; i++) {
        inflow_erc20_2[i] = ERC20Sum(n_i);
        outflow_erc20_2[i] = ERC20Sum(n_o);
        inflow_erc20_2[i].addr <== new_note_token_addr[i];
        outflow_erc20_2[i].addr <== new_note_token_addr[i];
        for (var j = 0; j <n_i; j++) {
            inflow_erc20_2[i].note_addr[j] <== spending_note_token_addr[j];
            inflow_erc20_2[i].note_amount[j] <== spending_note_erc20[j];
        }
        for (var j = 0; j <n_o; j++) {
            outflow_erc20_2[i].note_addr[j] <== new_note_token_addr[j];
            outflow_erc20_2[i].note_amount[j] <== new_note_erc20[j];
        }
        inflow_erc20_2[i].out === outflow_erc20_2[i].out;
    }
}

component main = ERC20ZeroSum(2, 2);
