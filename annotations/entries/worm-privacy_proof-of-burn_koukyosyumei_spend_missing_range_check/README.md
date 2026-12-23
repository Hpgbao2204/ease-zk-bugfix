Reached template: Spend (circuits/spend.circom).
Why: the zkbugs entrypoint redefines Spend inline, so the fixed codebase does not change it.
old.circom is the zkbugs entrypoint as shipped; new.circom applies the comparison of commit
90772b1 (AssertGreaterEqThan(200): Num2Bits(200) on both operands, then GreaterEqThan(200))
to the copy. The hashers are left as in the copy; the commit only renames them.
