Reached template: EmitIfInRange, through its only caller ExtractStringFromPoint (circuits/ExtractStringFromPoint.circom).
Why: the fix of PR #13 (merge 7c3402d) does not touch EmitIfInRange; it range-checks the length that
ExtractStringFromPoint feeds into it (RShift1(5) on pointAsBytes[0]). The zkbugs entrypoint instantiates
EmitIfInRange(5) alone, so it never reaches the patched code.
entry.circom compiles the caller against both codebases. input.json is a five-byte string "hello"
(first byte 10, so length 5), written for this study; zkbugs ships no input for the caller.
