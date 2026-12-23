Reached template: SetMembership (circuits/set/membership.circom).
Why: the zkbugs entrypoint is an inline copy of SetMembership, so the fixed codebase does not change it.
entry.circom instantiates the project's own template with the same parameter (length 3) and is
compiled against both codebases.
