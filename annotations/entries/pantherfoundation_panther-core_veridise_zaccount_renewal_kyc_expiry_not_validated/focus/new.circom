pragma circom 2.1.9;

include "circuits/circuits/templates/utils.circom";

// Focus on the patched statement of ZAccountRenewalV1
// (circuits/circuits/zAccountRenewalV1.circom), step [11.1]: the KYC
// certificate must not be expired at the new zAccount UTXO's create time.
// `enabled` stands for iskycSignedMessageHashIsEqualEnabled.out.
template KycExpiry() {
    signal input enabled;
    signal input zAccountUtxoOutCreateTime;
    signal input kycSignedMessageTimestamp;
    signal input zZoneKycExpiryTime;

    // [11.1] - Verify KYC certificate provided is not expired
    // kycSignedMessageTimestamp + zZoneKycExpiryTime >= zAccountCreateTime
    component isExpiredKYC = LessEqThanWhenEnabled(252);
    isExpiredKYC.enabled <== enabled;
    isExpiredKYC.in[0] <== zAccountUtxoOutCreateTime;
    isExpiredKYC.in[1] <== kycSignedMessageTimestamp + zZoneKycExpiryTime;
}

component main = KycExpiry();
