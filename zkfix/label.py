"""Stage 4c: the final label of each fix (Algorithm 3, last step).

Two axes are kept apart. Output determinism of the fixed version comes from
the check stage (Phase 2: Eq. (det) on the fixed version, whole circuit or
component by component). Semantic correctness comes from Phase 1 and Phase
3: effectiveness against confirmed counterexamples (replay stage) and the
absence of regressions on honest inputs U (check stage) and on the
regression candidates of E (replay stage).

  determinism    deterministic | residual | undecided | no-outputs | n/a
  effectiveness  effective | ineffective | undecided | unconfirmed | unreached
  regression     none | over

  label  over          a regression on U or E
         unreached     both versions compile to the same R1CS: the build
                       never reaches the patched code, so no claim is made
         ineffective   a confirmed counterexample keeps a proof
         unconfirmed   no confirmed counterexample: no claim is made
         partial       effective, but the fixed version is not deterministic
         complete      effective, deterministic, no regression
         unknown       effective, but determinism or a replay is undecided
         not compiled

  python -m zkfix label
"""
from collections import Counter

from .common import P, log, read_csv, write_csv


def determinism(c):
    if not c or "not compiled" in (c.get("reason") or ""):
        return "n/a"
    if "no outputs" in (c.get("reason") or "") or c.get("q_new") == "no-outputs":
        return "no-outputs"
    if str(c.get("residual")) == "1" or c.get("label") == "partial":
        return "residual"
    if c.get("q_new") == "unsat" or c.get("label") == "complete":
        return "deterministic"
    return "undecided"


def label(c, r):
    if (not c or "not compiled" in (c.get("reason") or "")) and (not r or r.get("reason") == "not compiled"):
        return "not compiled", "n/a", "unconfirmed", "none"
    det = determinism(c)
    eff = (r or {}).get("effectiveness") or "unconfirmed"
    reg = "over" if (c or {}).get("label") == "over" or int((r or {}).get("E_regress") or 0) > 0 else "none"
    if eff == "unreached":
        return "unreached", det, eff, "none"
    if reg == "over":
        lab = "over"
    elif eff == "ineffective":
        lab = "ineffective"
    elif eff == "unconfirmed":
        lab = "unconfirmed"
    elif eff == "undecided":
        lab = "unknown"
    elif det == "residual":
        lab = "partial"
    elif det == "deterministic":
        lab = "complete"
    else:
        lab = "unknown"
    return lab, det, eff, reg


def main(args):
    chk = {r["id"]: r for r in read_csv(P("results", "04_completeness.csv"))}
    rep = {r["id"]: r for r in read_csv(P("results", "04_replay.csv"))} if P("results", "04_replay.csv").exists() else {}
    rows = []
    for i in sorted(set(chk) | set(rep)):
        c, r = chk.get(i, {}), rep.get(i, {})
        lab, det, eff, reg = label(c, r)
        rows.append({"id": i, "label": lab, "determinism": det, "effectiveness": eff, "regression": reg,
                     "K": r.get("K", 0), "K_eliminated": r.get("K_eliminated", 0), "elim_by": r.get("elim_by", ""),
                     "check_label": c.get("label", ""), "scope": c.get("scope", "")})
    write_csv(P("results", "04_labels.csv"), rows)
    log("labels: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(r["label"] for r in rows).items())))
    log("determinism: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(r["determinism"] for r in rows).items())))
