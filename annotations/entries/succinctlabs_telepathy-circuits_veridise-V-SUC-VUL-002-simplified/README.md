Reached template: CoreVerifyPubkeyG1 (circuits/pairing/bls_signature.circom).
Why: the zkbugs entrypoint includes a local toy copy (CoreVerifyPubkeyG1ToyExample), so the fixed codebase does not change it.
old.circom compiles the copy as shipped; new.circom adds the check of commit b0c839c
(lt[idx].out === 1 for all ten BigLessThan comparisons) to the copy.
