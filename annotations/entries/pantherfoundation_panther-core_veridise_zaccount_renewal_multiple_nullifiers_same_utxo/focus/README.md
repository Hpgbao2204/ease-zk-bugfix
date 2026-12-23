Focus pair for V-PAN-VUL-002 (zAccountRenewalV1 can validate multiple nullifiers for the same UTXO).

Template: ZAccountRenewalV1, step [7] (nullifier of the spent zAccount UTXO), circuits/circuits/zAccountRenewalV1.circom.
Fix: commit b86ea316 ("z-account-renewal double-spend fix") adds BabyPbk(privKey) == pubKey before the nullifier hash.
old.circom keeps the vulnerable statement; new.circom adds the lines of b86ea316.
input.json was written for this study: private key 1234567, its BabyJubjub public key (k * Base8), commitment 777777.
Attack (report_attacks.json): another private key with the same public key and commitment gives a second nullifier for the same UTXO.
