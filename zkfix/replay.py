"""Stage 4b: confirmed counterexamples and their replay (Phase 1 of
Algorithm 3).

A fix can only be called effective against a counterexample of the
vulnerable version that is known to be wrong. This stage collects such
counterexamples K and asks, for each, whether any proof of it remains on the
fixed version. Three sources feed K; none of them replays a statement that
is not confirmed wrong.

forge   Output criterion. The honest witness generator W of the vulnerable
        version is run on the shipped input x0. If W(x0) = bottom, or its
        witness violates the vulnerable R1CS, nothing is confirmed. Otherwise
        out(x0, W(x0)) is the reference output o0 and the solver is asked for
        a witness of the vulnerable R1CS with x0 fixed and outputs o' != o0.
        A model is a confirmed wrong statement (x0, o'), unless o' is the
        honest output of the fixed version (then the fix changed the
        semantics and o' is not a counterexample).
model   Output criterion on the model of Eq. (det) that the check stage
        found for the whole vulnerable circuit: W is run on the model's
        input x; each model output that differs from out(x, W(x)) is a
        confirmed wrong statement. The honest side is never replayed.
report  Report criterion. (a) The shipped input is widened: one input family
        is set to 2^8, ..., 2^253 or p-1. E is the set of widened inputs that
        the vulnerable version accepts (W succeeds and its witness satisfies
        the R1CS) and the fixed version rejects. An element of E on a family
        that the audit report names as the attack vector is a confirmed
        counterexample. (b) Concrete attack inputs from the report, applied
        on top of x0, are confirmed if the vulnerable R1CS admits them.
        Both come from annotations/report_attacks.json.

Elimination of a confirmed statement is an `exists` query on the fixed
R1CS: inputs (and, for the output criterion, outputs) fixed by signal name;
unsat means no proof of the statement remains. The fix is
  effective    K is non-empty and every element is eliminated,
  ineffective  some element of K still has a proof on the fixed version,
  undecided    some query is unknown (or a name cannot be mapped),
  unconfirmed  K is empty: no claim about effectiveness is made.
Elements of E on families the report does not name are regression
candidates for Phase 3; families listed as `intended` were inspected and
are the documented domain of the fixed template. When the fixed version
rejects the shipped input x0 itself, x0 is an attack input and its widened
copies are not counted as regressions (E_base_rejected).

  python -m zkfix replay [--ids ...] [--jobs N] [--force]
"""
import json
import multiprocessing
import random
import re
import time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor

from .common import P, ROOT, cfg, log, read_csv, read_json, selected, write_csv, write_json
from .collect import load_bugs, zkbugs_dir
from . import circom
from .check import smt

VERSION = 5
EDGE_BITS = [8, 16, 32, 64, 128, 253]


def _rcfg():
    r = dict(timeout_s=120, replay_timeout_s=600, mem_gb=10, smt_max_constraints=60000, edge_max=40, edge_max_large=12,
             large_constraints=200000, jobs=4, seed=1, exists_max=16)
    r.update(cfg().get("replay", {}))
    return r


def _annotations():
    f = ROOT / "annotations" / "report_attacks.json"
    return json.loads(f.read_text()) if f.exists() else {}


def _note(bug_id, notes):
    for k, v in notes.items():
        if not k.startswith("_") and bug_id.endswith(k):
            return v
    return {}


def _fam(k):
    return re.sub(r"\[\d+\]", "[]", k)


def _entry_dir(bug):
    return ROOT / "annotations" / "entries" / bug["slug"]


def _shipped_input(bug, names, focus=False):
    """x0: the input written next to a hand-made entry (annotations/entries),
    else the input zkbugs ships. For a focus pair only the entry's own
    focus input counts."""
    ed = _entry_dir(bug)
    files = [ed / "focus" / "input.json"] if focus else [ed / "input.json"] + [
        zkbugs_dir() / bug["path"] / fn for fn in ("direct_input.json", "input.json")]
    for f in files:
        try:
            base = circom.flatten_inputs(json.loads(f.read_text()))
        except Exception:
            continue
        if base and set(base) >= set(names):
            return {k: base[k] for k in names}
    return None


def _check_row(bug_id):
    f = P("results", "04_completeness.csv")
    for r in read_csv(f) if f.exists() else []:
        if r["id"] == bug_id:
            return r
    return {}


def _new_det(crow):
    """(True, bits) when Eq. (det) is unsat for the fixed version on the
    whole circuit or compositionally."""
    if crow.get("q_new") == "unsat" and crow.get("scope") in ("circuit", "components"):
        b = crow.get("bits_new") or "field"
        return True, (10 ** 9 if b == "field" else int(b))
    return False, 0


def _edge_inputs(x0, prime, cap, seed):
    fams = {}
    for k in x0:
        fams.setdefault(_fam(k), []).append(k)
    width = max((v.bit_length() for v in x0.values()), default=1)
    vals = [(f"2^{b}", 1 << b) for b in EDGE_BITS if b > width] + [("p-1", prime - 1)]
    cands = []
    for f, ks in sorted(fams.items()):
        for tag, v in vals:
            a = dict(x0)
            for k in ks:
                a[k] = v
            cands.append((f, f"{f}={tag}", a))
    rnd = random.Random(f"{seed}:edge")
    if len(cands) > cap:
        cands = sorted(rnd.sample(cands, cap), key=lambda c: c[1])
    return cands, width


def _apply(x0, att, prime):
    """x0 with the report's attack values; a key may name a whole array
    (pubkey2) and copy another one ("=pubkey1"). None if a name is unknown."""
    a = dict(x0)
    for k, v in att.items():
        if k in a:
            a[k] = _value(v, prime, x0)
            continue
        ks = [n for n in a if n.startswith(k + "[")]
        if not ks:
            return None
        for n in ks:
            if isinstance(v, str) and v.startswith("="):
                src = v[1:] + n[len(k):]
                if src not in x0:
                    return None
                a[n] = x0[src]
            else:
                a[n] = _value(v, prime, x0)
    return a


def _accepts(build, r1cs, inp, wd):
    w, err = circom.gen_witness(build, circom.inputs_json(inp), wd)
    if w is None:
        return False, None, err
    bad = circom.satisfied(r1cs, w)
    return bad == 0, w, ("" if bad == 0 else f"{bad} constraints violated")


def _value(v, prime, x=None):
    if isinstance(v, str) and v.startswith("="):
        return x[v[1:]]
    if isinstance(v, str) and v.startswith("p-"):
        return prime - int(v[2:])
    return int(v) % prime


class Side:
    """One compiled version: R1CS, symbols, input and output wires by name."""

    def __init__(self, build, rename=None):
        self.build = build
        self.rename = rename or {}
        self.r1cs = circom.read_r1cs(build["r1cs"])
        self.sym = circom.read_sym(build["sym"])
        self.inputs = circom.input_layout(self.r1cs, self.sym)
        self.n_out = self.r1cs["n_out"]
        self.in_idx = {circom._canon_name(n): w for w, n in self.inputs}
        self.out_idx = {}
        for o in range(1, 1 + self.n_out):
            self.out_idx.setdefault(circom._canon_name(self.sym.get(o, "")), o)

    def fix(self, x, outs=None, src=None):
        """Wire assignment for statement (x, outs); outs are keyed by output
        wire of `src`. None if a name has no counterpart here."""
        fixed = {}
        for nm, v in x.items():
            w = self.in_idx.get(circom._canon_name(nm))
            if w is None:
                return None
            fixed[str(w)] = v
        for o, v in (outs or {}).items():
            nm = circom._canon_name(src.sym.get(int(o), ""))
            w = self.out_idx.get(nm)
            if w is None:
                # an output the fix renamed (annotations: "rename": {old: new})
                for a, b in self.rename.items():
                    if nm.endswith("." + a) or nm == a or a + "[" in nm:
                        w = self.out_idx.get(nm.replace(a, b, 1))
                        break
            if w is None:
                return None
            fixed[str(w)] = v
        return fixed


def _exists(side, fixed, tag, slug, rc, x=None, wd=None):
    """Is the statement admitted by side's R1CS? When the statement fixes
    inputs only and the honest witness generator produces a satisfying
    witness for them, that witness answers the query."""
    if fixed is None:
        return "unmapped", ""
    if x is not None and wd is not None:
        ok, _, _ = _accepts(side.build, side.r1cs, x, wd)
        if ok:
            return "sat", "witness"
    r = smt({"kind": "exists", "r1cs": side.build["r1cs"], "fixed": fixed, "timeout_s": rc["replay_timeout_s"],
             "smt_cap": rc["smt_max_constraints"]}, tag, slug, mem_gb=rc["mem_gb"])
    return r.get("result", "unknown"), r.get("by", "")


VERDICT = {"unsat": "eliminated", "sat": "accepted"}


def replay_fix(item):
    bug, fixrow, force = item
    rc = _rcfg()
    out_path = P("work", "replay", bug["slug"], "result.json")
    if not force:
        c = read_json(out_path)
        if c and c.get("version") == VERSION:
            return c
    t0 = time.time()
    note = _note(bug["id"], _annotations())
    named = set(note.get("families", []))
    intended = set(note.get("intended", []))
    row = {"version": VERSION, "id": bug["id"], "slug": bug["slug"], "vulnerability": bug["vulnerability"],
           "root_cause": bug.get("root_cause", ""), "n_constraints": fixrow.get("n_constraints", ""),
           "annotated": int(bool(note)), "focus": 0, "x0": 0, "x0_old_ok": 0, "x0_new_ok": 0,
           "forge_old": "", "forge_by": "", "forge_s": "", "forge_confirmed": 0, "forge_new": "", "forge_new_by": "",
           "model_confirmed": 0, "model_new": "",
           "edge_n": 0, "edge_width": "", "E": 0, "E_named": 0, "E_intended": 0, "E_regress": 0,
           "edge_both": 0, "edge_new_only": 0, "edge_neither": 0, "E_base_rejected": 0, "E_examples": "", "regress_examples": "",
           "rep_n": 0, "rep_confirmed": 0,
           "K": 0, "K_eliminated": 0, "K_accepted": 0, "K_undecided": 0, "elim_by": "",
           "effectiveness": "", "reason": ""}
    try:
        pair = read_json(P("work", "build", bug["slug"], "pair.json"))
        if not pair or not (pair.get("old") or {}).get("ok") or not (pair.get("new") or {}).get("ok"):
            fp = read_json(P("work", "build", bug["slug"], "pair-focus.json"))
            if not (fp and (fp.get("old") or {}).get("ok") and (fp.get("new") or {}).get("ok")):
                row["reason"] = "not compiled"
                return _done(row, t0, out_path)
            pair = fp     # the whole circuit does not compile here; Phase 1 on the focus pair
        if Path(pair["old"]["r1cs"]).read_bytes() == Path(pair["new"]["r1cs"]).read_bytes():
            # The direct entrypoint never reaches the patched code: both
            # versions compile to the same R1CS, so the fix cannot be judged.
            row["effectiveness"], row["reason"] = "unreached", "fixed build identical to vulnerable build"
            return _done(row, t0, out_path)
        old, new = Side(pair["old"]), Side(pair["new"], note.get("rename"))
        prime = old.r1cs["prime"]
        crow = _check_row(bug["id"])
        wd = P("work", "replay", bug["slug"])
        K = []          # (source, verdict, by)

        def replay(src, fixed, tag, x=None):
            v, by = _exists(new, fixed, tag, bug["slug"], rc, x, wd / "wit-new")
            K.append((src, VERDICT.get(v, "undecided"), by))
            return VERDICT.get(v, "undecided"), by

        # ---- model: the whole-circuit model of Eq. (det) for the vulnerable version
        if crow.get("q_old") == "sat" and crow.get("scope") == "circuit":
            b = crow.get("bits_old") or "field"
            res = read_json(P("work", "check", bug["slug"], f"det-old-0-B{b}.result.json")) or {}
            if res.get("result") == "sat":
                w1 = {int(k): int(v) for k, v in res["w1"].items()}
                x = {nm: w1.get(w, 0) for w, nm in old.inputs}
                ok, wh, _ = _accepts(old.build, old.r1cs, x, wd / "wit-model")
                if ok:
                    sides = [{str(o): w1.get(o, 0) for o in range(1, 1 + old.n_out)},
                             {str(k): int(v) for k, v in res["w2_out"].items()}]
                    ref = {str(o): wh[o] for o in range(1, 1 + old.n_out)}
                    wrong = [s for s in sides if s != ref]
                    row["model_confirmed"] = len(wrong)
                    vs = [replay("model", new.fix(x, s, old), f"replay-model-{i}")[0] for i, s in enumerate(wrong)]
                    row["model_new"] = ";".join(vs)
                else:
                    row["model_new"] = "W rejects the model input"

        x0 = _shipped_input(bug, [n for _, n in old.inputs])
        if x0 is None:
            # no input fits the whole circuit: Phase 1 runs on the focus pair, a
            # wrapper around the patched statement with its own input (reach stage)
            fp = read_json(P("work", "build", bug["slug"], "pair-focus.json"))
            if fp and (fp.get("old") or {}).get("ok") and (fp.get("new") or {}).get("ok"):
                old, new = Side(fp["old"]), Side(fp["new"], note.get("rename"))
                x0 = _shipped_input(bug, [n for _, n in old.inputs], focus=True)
                row["focus"] = 1
                crow = {}
        if x0 is None:
            row["reason"] = "no shipped input"
        else:
            row["x0"] = 1
            ok_old, w0, _ = _accepts(old.build, old.r1cs, x0, wd / "wit-old")
            ok_new, w0n, _ = _accepts(new.build, new.r1cs, x0, wd / "wit-new")
            row["x0_old_ok"], row["x0_new_ok"] = int(ok_old), int(ok_new)

            # ---- forge on x0 (output criterion)
            if not ok_old:
                row["forge_old"] = "no-honest-witness"
            else:
                out0 = {str(o): w0[o] for o in range(1, 1 + old.n_out)}
                res = smt({"kind": "forge", "r1cs": old.build["r1cs"], "timeout_s": rc["timeout_s"],
                           "smt_cap": rc["smt_max_constraints"], "fixed": {str(w): w0[w] for w, _ in old.inputs},
                           "out0": out0}, "forge-old", bug["slug"], mem_gb=rc["mem_gb"])
                row["forge_old"], row["forge_by"], row["forge_s"] = res.get("result"), res.get("by", ""), res.get("wall", "")
                if res.get("result") == "sat":
                    forged = {k: int(v) for k, v in res["forged_out"].items()}
                    fixed = new.fix(x0, forged, old)
                    honest_new = ok_new and fixed is not None and all(
                        w0n[int(w)] == v for w, v in fixed.items() if int(w) <= new.n_out)
                    if honest_new:
                        row["forge_new"] = "is the fixed honest output"
                    else:
                        row["forge_confirmed"] = 1
                        det, bits = _new_det(crow)
                        width = max((v.bit_length() for v in x0.values()), default=1)
                        if fixed is not None and det and width <= bits and ok_new:
                            # the fixed version is deterministic on inputs of this width, so the
                            # only output it admits for x0 is its honest one, which differs from o'
                            K.append(("forge", "eliminated", "determinism"))
                            row["forge_new"], row["forge_new_by"] = "eliminated", "determinism"
                        else:
                            row["forge_new"], row["forge_new_by"] = replay("forge", fixed, "replay-forge")

            # ---- widened inputs: E, split by what the report names
            big = (float(fixrow.get("n_constraints") or 0) or len(old.r1cs["constraints"])) > rc["large_constraints"]
            cands, width = _edge_inputs(x0, prime, rc["edge_max_large"] if big else rc["edge_max"], rc["seed"])
            row["edge_n"], row["edge_width"] = len(cands), width
            ex, rg, n_named = [], [], 0
            for fam, tag, a in cands:
                ao, _, _ = _accepts(old.build, old.r1cs, a, wd / "wit-old")
                an, _, _ = _accepts(new.build, new.r1cs, a, wd / "wit-new")
                if ao and an:
                    row["edge_both"] += 1
                elif an:
                    row["edge_new_only"] += 1
                elif not ao:
                    row["edge_neither"] += 1
                else:
                    row["E"] += 1
                    if fam in named:
                        row["E_named"] += 1
                        n_named += 1
                        if n_named <= rc["exists_max"]:
                            replay("report", new.fix(a), f"replay-E-{n_named}", a)
                        else:
                            K.append(("report", "undecided", "cap"))
                        if len(ex) < 4:
                            ex.append(tag)
                    elif fam in intended:
                        row["E_intended"] += 1
                    elif not ok_new:
                        # the fixed version rejects x0 itself: x0 is an attack input, and a
                        # widened copy of it is rejected for that reason, not a regression
                        row["E_base_rejected"] += 1
                    else:
                        row["E_regress"] += 1
                        if len(rg) < 4:
                            rg.append(tag)
            row["E_examples"], row["regress_examples"] = ";".join(ex)[:240], ";".join(rg)[:240]

            # ---- concrete attacks from the report
            for i, att in enumerate(note.get("reject", [])):
                a = _apply(x0, att, prime)
                if a is not None:
                    row["rep_n"] += 1
                    vo, _ = _exists(old, old.fix(a), f"attack-old-{i}", bug["slug"], rc, a, wd / "wit-old")
                    if vo == "sat":
                        row["rep_confirmed"] += 1
                        replay("attack", new.fix(a), f"replay-attack-{i}", a)

            # ---- report inputs on which the vulnerable version admits a wrong output
            for i, att in enumerate(note.get("forge_at", [])):
                a = _apply(x0, att, prime)
                if a is None:
                    continue
                row["rep_n"] += 1
                ok_n, wn, _ = _accepts(new.build, new.r1cs, a, wd / "wit-new")
                if not ok_n:
                    continue
                # reference: the honest output of the fixed version on a, mapped to old's wires
                ref = {}
                for o in range(1, 1 + old.n_out):
                    m = new.fix({}, {str(o): 0}, old)
                    if m is None:
                        ref = None
                        break
                    ref[str(o)] = wn[int(next(iter(m)))]
                if ref is None:
                    K.append(("attack", "undecided", "unmapped"))
                    continue
                res = smt({"kind": "forge", "r1cs": old.build["r1cs"], "timeout_s": rc["timeout_s"],
                           "smt_cap": rc["smt_max_constraints"],
                           "fixed": old.fix(a) or {}, "out0": ref}, f"forge-at-{i}", bug["slug"], mem_gb=rc["mem_gb"])
                if res.get("result") == "sat":
                    row["rep_confirmed"] += 1
                    forged = {k: int(v) for k, v in res["forged_out"].items()}
                    replay("attack", new.fix(a, forged, old), f"replay-forge-at-{i}")

        row["K"] = len(K)
        row["K_eliminated"] = sum(v == "eliminated" for _, v, _ in K)
        row["K_accepted"] = sum(v == "accepted" for _, v, _ in K)
        row["K_undecided"] = sum(v == "undecided" for _, v, _ in K)
        row["elim_by"] = ";".join(sorted({b for _, v, b in K if v == "eliminated" and b}))
        row["effectiveness"] = ("unconfirmed" if not K else "ineffective" if row["K_accepted"]
                                else "undecided" if row["K_undecided"] else "effective")
    except Exception as exc:  # keep the run going; the row says what failed
        row["reason"] = f"{type(exc).__name__}: {exc}"[:200]
    return _done(row, t0, out_path)


def _done(row, t0, out_path):
    if not row.get("effectiveness"):
        row["effectiveness"] = "unconfirmed"
    row["seconds"] = round(time.time() - t0, 1)
    write_json(out_path, row)
    return row


def _safe(item):
    try:
        return replay_fix(item)
    except Exception as exc:
        return {"id": item[0]["id"], "effectiveness": "unconfirmed", "reason": f"{type(exc).__name__}: {exc}"[:200]}


def main(args):
    fixes = {r["id"]: r for r in read_csv(P("results", "02_fixes.csv"))}
    bugs = [b for b in selected(load_bugs(), args) if b["id"] in fixes and b["dsl"] == "Circom"]
    rc = _rcfg()
    nj = getattr(args, "jobs", None) or rc["jobs"]
    log(f"replaying {len(bugs)} Circom fixes with {nj} workers (t={rc['replay_timeout_s']}s, "
        f"SMT up to {rc['smt_max_constraints']} constraints, up to {rc['edge_max']} widened inputs)")
    items = [(b, fixes[b["id"]], getattr(args, "force", False)) for b in bugs]
    items.sort(key=lambda it: -float(it[1].get("n_constraints") or 0))
    rows = []
    with ProcessPoolExecutor(nj, mp_context=multiprocessing.get_context("fork")) as ex:
        for row in ex.map(_safe, items):
            rows.append(row)
            log(f"  {row['id']}: {row.get('effectiveness', '')} K={row.get('K', 0)} "
                f"(eliminated {row.get('K_eliminated', 0)}, accepted {row.get('K_accepted', 0)}, "
                f"undecided {row.get('K_undecided', 0)}) forge={row.get('forge_old', '')}/{row.get('forge_new', '')} "
                f"E={row.get('E', 0)} named={row.get('E_named', 0)} regress={row.get('E_regress', 0)} "
                f"attacks={row.get('rep_confirmed', 0)}/{row.get('rep_n', 0)} {row.get('seconds', '')}s "
                f"{row.get('reason', '')}")
    done = {r["id"] for r in rows}
    for b in load_bugs():
        if b["id"] in fixes and b["id"] not in done:
            old = read_json(P("work", "replay", b["slug"], "result.json"))
            if old:
                rows.append(old)
    write_csv(P("results", "04_replay.csv"), rows)
    from collections import Counter
    log("effectiveness: " + ", ".join(f"{k}={v}" for k, v in sorted(Counter(r.get("effectiveness", "") for r in rows).items())))
