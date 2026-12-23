"""Stage 4: bounded differential completeness check (Algorithm 3) for Circom
fixes whose vulnerable and fixed versions both compile.

The determinism query phi(C) (Eq. det) is asked of a *scope*: the whole
circuit (main) or one component instance turned into a virtual circuit
(zkfix.modular). The scopes are the lowest common ancestor R of the changed
instances and every ancestor of R up to main; the verdict comes from the
largest scope that the check decides.

Phase 1  effectiveness: a counterexample (x, o1, o2) found on the vulnerable
         version of the scope is replayed on the fixed version; the fix is
         ineffective if the fixed scope still accepts both (x, o1) and (x, o2).
Phase 2  residual: phi on the fixed scope over D_B.
Phase 3  regression: honest inputs U accepted by the vulnerable circuit must
         still give a witness of the fixed circuit that satisfies its R1CS.

Each phi query first propagates the wires fixed by the inputs (no size
limit; a proof by propagation holds for any input, not only D_B), and calls
the SMT solver only below check.smt_max_constraints. A query decided by the
solver is repeated for wider inputs (check.bits_sweep) until it times out or
finds a counterexample. With check.sweep, phi is also asked of every distinct
component shape of both versions, which counts the under-constrained
component instances that the fix removes or leaves.

Version 3 adds (i) a cover step: when no scope of the chain is decided
(e.g. main has no outputs), each deepest changed component is checked in
the largest ancestor that has outputs and is decided, and the fix is judged
on that set of scopes; (ii) a triage of the inputs that only the vulnerable
version accepts: an input on which the vulnerable circuit returns the
all-zero output while honest inputs do not, or the same output as a
different input, reproduces the bug rather than an honest use and is not
counted as a regression; so does an input that meets the attack condition
the report states (annotations/report_attacks.json, "attack_if"), which
matters for scopes without outputs. The rejected inputs and their triage are
kept in work/check/<slug>/rejected.json; (iii) per-fix budgets for heavy fixes
(check.heavy_ids).
"""
import hashlib
import multiprocessing
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .common import P, ROOT, cfg, log, read_csv, read_json, run, selected, write_csv, write_json
from .collect import load_bugs, zkbugs_dir
from . import circom, modular

LABELS = ["complete", "partial", "ineffective", "over", "unknown"]
VERSION = 3


# ------------------------------------------------------------------ triage
def _attack_if(bug_id):
    """The attack condition a report states, written as a predicate on the
    inputs (annotations/report_attacks.json, key "attack_if"). An honest input
    that only the vulnerable version accepts and that meets it is the attack
    the fix removes, not a regression."""
    import json
    f = ROOT / "annotations" / "report_attacks.json"
    notes = json.loads(f.read_text()) if f.exists() else {}
    for k, v in notes.items():
        if not k.startswith("_") and bug_id.endswith(k):
            return v.get("attack_if") or []
    return []


def _holds(conds, a):
    """Any of: {"ne": [famA, famB]} the two input arrays differ;
    {"not_in": [x, fam]} x is no element of the array; {"ge": [x, c]} x >= c."""
    import re

    def arr(fam):
        pat = re.compile("^" + re.escape(fam).replace(r"\[\]", r"\[(\d+)\]") + "$")
        got = sorted((int(m.group(1)), int(v)) for k, v in a.items() for m in [pat.match(k)] if m)
        return [v for _, v in got]

    for c in conds:
        (op, args), = c.items()
        if op == "ne" and arr(args[0]) != arr(args[1]):
            return True
        if op == "not_in" and int(a[args[0]]) not in arr(args[1]):
            return True
        if op == "ge" and int(a[args[0]]) >= int(args[1]):
            return True
    return False


# ------------------------------------------------------------------ queries
def smt(query, tag, slug, mem_gb=None):
    ck = cfg()["check"]
    d = P("work", "check", slug)
    qf, rf = d / f"{tag}.query.json", d / f"{tag}.result.json"
    write_json(qf, query)
    if rf.exists():
        rf.unlink()
    t0 = time.time()
    r = run([sys.executable, "-m", "zkfix.smt", str(qf), str(rf)], cwd=ROOT, check=False,
            timeout=query["timeout_s"] + ck.get("prop_timeout_s", 1800), mem_gb=mem_gb or ck["mem_gb"])
    res = read_json(rf) or {"result": "unknown", "error": "timeout" if r.returncode == 124 else
                            ("memory/crash rc=%d" % r.returncode)}
    res["wall"] = round(time.time() - t0, 2)
    return res


class Scope:
    """One query target: main (the .r1cs file) or a component instance."""

    def __init__(self, tree, inst, build, tpl, slug, side):
        self.tree, self.inst, self.side, self.slug = tree, inst, side, slug
        self.ok, self.why = True, ""
        if inst == "main":
            self.src = {"r1cs": build["r1cs"]}
            ins, outs, _ = tree.interface("main", tpl)
            self.ins, self.outs = ins, outs
            self.names = None
        else:
            itf = tree.interface(inst, tpl)
            if itf is None:
                self.ok, self.why = False, "no interface"
                return
            ins, outs, _ = itf
            if not outs:
                self.ok, self.why = False, "no outputs"
                return
            v = tree.virtual(inst, ins, outs)
            f = P("work", "check", slug, "virtual", f"{side}-{hashlib.sha1(inst.encode()).hexdigest()[:12]}.json")
            modular.write_virtual(f, v)
            self.src = {"vr1cs": str(f)}
            self.ins = list(range(1 + len(outs), 1 + len(outs) + len(ins)))
            self.outs = list(range(1, 1 + len(outs)))
            self.names = {int(k): n for k, n in v["names"].items()}
        self.size = tree.size[inst]

    def name(self, w):
        if self.names is not None:
            return self.names.get(w, f"_w{w}")
        return self.tree._rel("main", w)

    def index(self):
        if self.names is not None:
            return {n: w for w, n in self.names.items()}
        return {self.tree._rel("main", w): w for w in self.tree.name}


def det(scope, tag, bits, timeout, mem_gb=None, smt_cap=None):
    ck = cfg()["check"]
    q = {"kind": "det", **scope.src, "bits": bits, "timeout_s": timeout,
         "smt_cap": ck.get("smt_max_constraints", 0) if smt_cap is None else smt_cap}
    if ck.get("ff_solver"):
        q["ff_solver"] = ck["ff_solver"]
    res = smt(q, tag, scope.slug, mem_gb)
    if res["result"] == "unknown" and res.get("by") != "cap" and ck.get("fallback_ff_solver"):
        q["ff_solver"] = ck["fallback_ff_solver"]
        res2 = smt(q, tag + "-fallback", scope.slug, mem_gb)
        res2["fallback"] = True
        if res2["result"] != "unknown":
            return res2
    return res


def det_sweep(scope, tag):
    """phi for B in bits_sweep: stops at a counterexample, a proof by
    propagation (valid for every input) or the first undecided width.
    Returns the last decided result with "bits" = its width ("field" for
    propagation), or the first undecided one."""
    ck = cfg()["check"]
    widths = ck.get("bits_sweep") or [ck["bound_bits"]]
    best, spent = None, 0.0
    for b in widths:
        r = det(scope, f"{tag}-B{b}", b, ck["timeout_s"])
        spent += r.get("wall", 0) or 0
        if r["result"] == "unsat" and r.get("by") == "propagation":
            r["bits"] = "field"
            best = r
            break
        if r["result"] in ("sat", "unsat"):
            r["bits"] = b
            best = r
            if r["result"] == "sat":
                break
            continue
        if best is None:
            best = r
        break
    best["spent"] = round(spent, 2)
    return best


def extend(scope_new, scope_old, cex, slug, k):
    """Does the fixed scope accept the input/output values of one side of the
    counterexample found on the vulnerable scope?"""
    ck = cfg()["check"]
    idx = scope_new.index()
    fixed = {}
    for w in scope_old.ins + scope_old.outs:
        n = scope_old.name(w)
        if n in idx and str(w) in cex:
            fixed[idx[n]] = cex[str(w)]
    if not fixed:
        return {"result": "unknown", "error": "no common signals"}
    return smt({"kind": "extend", **scope_new.src, "fixed": fixed, "timeout_s": ck["timeout_s"]},
               f"extend-{k}", slug)


def phase1(sn, so, ro, slug):
    """(bug_visible, effective, ineffective) for one scope.

    A model of Eq. (det) on the vulnerable scope shows that the scope is
    not output-deterministic, but it does not say which of its two outputs
    is wrong. Replaying both would replay the honest one too, so this stage
    only records that the bug is visible. Effectiveness is decided in the
    replay stage, which replays confirmed counterexamples only (an output
    that differs from the honest witness generator's, or an attack that the
    report names); see zkfix/replay.py and zkfix/label.py."""
    if ro and ro.get("result") == "sat" and so is not None and sn is not None:
        return 1, "replay", False
    if ro and ro.get("result") == "unsat":
        return 0, "replay", False
    return "", "replay", False


def cover(t_new, t_old, new, old, tpl_new, tpl_old, deepest, done, slug):
    """For each shape of the deepest changed instances, walk up from a
    representative and keep the largest ancestor whose fixed version is
    decided (stop at the first undecided level above a decided one).
    `done` caches results per instance."""
    ck = cfg()["check"]
    shapes = t_new.shapes()
    groups = {}
    for i in deepest:
        groups.setdefault(shapes[i][1], []).append(i)
    picked, spent = [], 0.0
    for h, insts in list(groups.items())[:ck.get("cover_max", 40)]:
        rep_i = sorted(insts)[0]
        best = None
        for anc in modular.chain(rep_i):
            if t_new.size.get(anc, 0) > ck.get("cover_max_constraints", 300000):
                break
            if anc not in done:
                key = hashlib.sha1(anc.encode()).hexdigest()[:10]
                sn = Scope(t_new, anc, new, tpl_new, slug, "cover-new")
                rn = det_sweep(sn, f"cover-new-{key}") if sn.ok else {"result": sn.why}
                so, ro = None, None
                if sn.ok and anc in t_old.inst and rn.get("result") in ("sat", "unsat"):
                    so = Scope(t_old, anc, old, tpl_old, slug, "cover-old")
                    ro = det_sweep(so, f"cover-old-{key}") if so.ok else None
                    so = so if so.ok else None
                spent += (rn.get("spent") or 0) + ((ro or {}).get("spent") or 0)
                done[anc] = (rn, ro, sn if sn.ok else None, so)
            rn, ro, sn, so = done[anc]
            if rn.get("result") in ("sat", "unsat"):
                best = (anc, rn, ro, sn, so)
                if rn["result"] == "sat":
                    break
            elif rn.get("result") in ("no outputs", "no-outputs", "no interface"):
                continue            # this level cannot be asked; try the next one up
            elif best is not None:
                break               # undecided above a decided scope: keep the decided one
        picked.append((h, len(insts), best))
    return picked, spent


# ------------------------------------------------------------------ sweep
def sweep_shapes(tree, build, tpl, slug, side):
    """phi for every distinct component shape (B = bound_bits, short
    timeout). Returns counts over instances and the constraints covered by
    instances proven deterministic."""
    ck = cfg()["check"]
    shapes = tree.shapes()
    groups = {}
    for i in tree.inst:
        groups.setdefault(shapes[i][1], []).append(i)
    verdict = {}
    t0 = time.time()
    for h, insts in sorted(groups.items(), key=lambda kv: tree.size[kv[1][0]]):
        rep = sorted(insts)[0]
        if tree.size[rep] == 0:
            verdict[h] = "empty"
            continue
        if tree.size[rep] > ck.get("sweep_max_constraints", 300000):
            verdict[h] = "skipped"
            continue
        sc = Scope(tree, rep, build, tpl, slug, f"sweep-{side}")
        if not sc.ok:
            verdict[h] = sc.why
            continue
        r = det(sc, f"sweep-{side}-{h[:10]}", ck["bound_bits"], ck.get("sweep_timeout_s", 20),
                mem_gb=ck.get("sweep_mem_gb", ck["mem_gb"]))
        verdict[h] = r["result"] + ("-prop" if r.get("by") == "propagation" else "")
        if sc.src.get("vr1cs"):
            Path(sc.src["vr1cs"]).unlink(missing_ok=True)
    proven = {i for h, insts in groups.items() if verdict[h].startswith("unsat") for i in insts}
    covered = 0
    for i in tree.inst:
        j = i
        while j and j not in proven:
            j = j.rsplit(".", 1)[0] if "." in j else ""
        if j:
            covered += len(tree.own[i])
    cnt = lambda pred: sum(len(insts) for h, insts in groups.items() if pred(verdict[h]))
    return {"inst": len(tree.inst), "shapes": len(groups),
            "det": cnt(lambda v: v.startswith("unsat")), "det_prop": cnt(lambda v: v == "unsat-prop"),
            "nondet": cnt(lambda v: v == "sat"), "undecided": cnt(lambda v: v in ("unknown", "error", "skipped")),
            "no_outputs": cnt(lambda v: v in ("no outputs", "no-outputs", "empty")),
            "no_interface": cnt(lambda v: v == "no interface"),
            "cons": len(tree.r1cs["constraints"]), "cons_covered": covered,
            "seconds": round(time.time() - t0, 1),
            "nondet_insts": sorted(i for h, insts in groups.items() if verdict[h] == "sat" for i in insts)}


# ------------------------------------------------------------------ one fix
def _libs(bug, build, which):
    if build.get("libs"):
        return build["libs"], build.get("entry")
    bugdir = zkbugs_dir() / bug["path"]
    cb = zkbugs_dir() / bug["codebase"]
    if which == "new":
        cb = cb.parent / f"{cb.name}__fixed_{bug['slug']}"
    fl = circom.link_flags(bugdir, cb)
    entry = bugdir / (bug.get("direct_entrypoint") or "circuit.circom")
    return [fl[i + 1] for i, f in enumerate(fl[:-1]) if f == "-l"], str(entry)


def check_fix(item):
    bug = item[0]
    ck = cfg()["check"]
    keep = {k: ck.get(k) for k in ("timeout_s", "mem_gb", "fallback_ff_solver")}
    if _heavy(bug):
        ck["timeout_s"] = ck.get("heavy_timeout_s", ck["timeout_s"])
        ck["mem_gb"] = ck.get("heavy_mem_gb", ck["mem_gb"])
        ck["fallback_ff_solver"] = ck.get("heavy_fallback_ff_solver", ck.get("fallback_ff_solver", ""))
    try:
        return _check_fix(item)
    finally:
        ck.update(keep)


def _check_fix(item):
    bug, fixrow, force = item
    ck = cfg()["check"]
    out_path = P("work", "check", bug["slug"], "result.json")
    if not force:
        c = read_json(out_path)
        if c and c.get("version") == VERSION:
            return c
    t0 = time.time()
    row = {"version": VERSION, "id": bug["id"], "slug": bug["slug"], "dsl": bug["dsl"],
           "vulnerability": bug["vulnerability"], "label": "unknown", "scope": "", "scope_path": "",
           "scope_constraints": "", "effective": "", "bug_visible": "", "residual": "", "regression": "",
           "reason": "", "n_constraints": fixrow.get("n_constraints", ""), "q_old": "", "q_new": "",
           "q_old_s": "", "q_new_s": "", "by_old": "", "by_new": "", "bits_old": "", "bits_new": "",
           "wires_new": "", "prop_wires_new": "", "outputs_new": "", "outputs_fixed_new": "",
           "n_inst_new": "", "n_shapes_new": "", "changed_inst": "", "chain": "",
           "local_checked": 0, "local_inst": 0, "local_unsat": 0, "local_sat": 0, "local_unknown": 0,
           "U": 0, "U_old_ok": 0, "U_new_ok": 0, "over_inputs": "", "compiler_old": "", "compiler_new": "",
           "smt_seconds": 0.0, "cover_groups": "", "cover_decided": "", "cover_sat": "",
           "U_rejected_attack": 0, "over_triage": ""}
    pair = read_json(P("work", "build", bug["slug"], "pair.json"))
    if not pair or not (pair.get("old") or {}).get("ok") or not (pair.get("new") or {}).get("ok"):
        row["reason"] = "not compiled"
        row["seconds"] = 0
        write_json(out_path, row)
        return row
    old, new = pair["old"], pair["new"]
    row["compiler_old"] = old.get("compiler", "circom") + ("+" + old["fallback"] if old.get("fallback") else "")
    row["compiler_new"] = new.get("compiler", "circom") + ("+" + new["fallback"] if new.get("fallback") else "")
    r_old, r_new = circom.read_r1cs(old["r1cs"]), circom.read_r1cs(new["r1cs"])
    t_old = modular.Tree(r_old, circom.read_sym_full(old["sym"])[0])
    t_new = modular.Tree(r_new, circom.read_sym_full(new["sym"])[0])
    lo, eo = _libs(bug, old, "old")
    ln, en = _libs(bug, new, "new")
    tpl_old = modular.templates_from_sources(eo, lo)
    tpl_new = modular.templates_from_sources(en, ln)
    changed, deepest, root = modular.changed_instances(t_old, t_new)
    row["n_constraints"] = len(r_new["constraints"])
    row["n_inst_new"], row["n_shapes_new"] = len(t_new.inst), len({v[1] for v in t_new.shapes().values()})
    row["changed_inst"] = len(changed)
    smt_s = 0.0

    # ---- scopes from the root of the change up to main
    chain = modular.chain(root) if root else ["main"]
    row["chain"] = " > ".join(f"{c}:{t_new.size[c]}" for c in chain)
    results = []          # (inst, new result, old result, scope_new, scope_old)
    for inst in chain:
        sn = Scope(t_new, inst, new, tpl_new, bug["slug"], "new")
        if not sn.ok:
            results.append((inst, {"result": sn.why}, None, None, None))
            continue
        rn = det_sweep(sn, f"det-new-{len(results)}")
        so, ro = None, None
        if inst in t_old.inst:
            so = Scope(t_old, inst, old, tpl_old, bug["slug"], "old")
            if so.ok:
                ro = det_sweep(so, f"det-old-{len(results)}")
            else:
                so = None
        smt_s += (rn.get("spent") or 0) + ((ro or {}).get("spent") or 0)
        results.append((inst, rn, ro, sn, so))
    decided = [x for x in results if x[1].get("result") in ("sat", "unsat")]
    pick = decided[-1] if decided else next((x for x in reversed(results) if x[3] is not None), results[-1])
    inst, rn, ro, sn, so = pick
    row["scope"] = "circuit" if inst == "main" else "component"
    row["scope_path"] = inst
    row["scope_constraints"] = t_new.size.get(inst, "")
    row["q_new"], row["q_new_s"] = rn.get("result", ""), rn.get("wall", "")
    row["by_new"], row["bits_new"] = rn.get("by", ""), rn.get("bits", "")
    row["wires_new"], row["prop_wires_new"] = rn.get("wires", ""), rn.get("unique", "")
    row["outputs_new"], row["outputs_fixed_new"] = rn.get("outputs", ""), rn.get("outputs_fixed", "")
    if rn.get("error"):
        row["reason"] = f"new: {rn['error']}"[:120]
    if rn.get("result") in ("no-outputs", "no outputs"):
        row["reason"] = "scope has no outputs; Eq. det does not apply"
    if rn.get("by") == "cap":
        row["reason"] = f"> {ck.get('smt_max_constraints')} constraints after propagation"
    if ro:
        row["q_old"], row["q_old_s"] = ro.get("result", ""), ro.get("wall", "")
        row["by_old"], row["bits_old"] = ro.get("by", ""), ro.get("bits", "")

    # ---- Phase 1: effectiveness on the verdict scope
    row["bug_visible"], row["effective"], ineffective = phase1(sn, so, ro, bug["slug"])
    # ---- Phase 2: residual
    res_flag = rn.get("result") == "sat"
    row["residual"] = {"sat": 1, "unsat": 0}.get(rn.get("result"), "")
    undec = rn.get("result") not in ("sat", "unsat")

    # ---- cover: no scope of the chain is decided -> largest decided ancestor of each changed shape
    if undec and deepest and ck.get("cover", True):
        done = {}
        picked, spent = cover(t_new, t_old, new, old, tpl_new, tpl_old, deepest, done, bug["slug"])
        smt_s += spent
        dec = [p for p in picked if p[2] is not None]
        row["cover_groups"], row["cover_decided"] = len(picked), len(dec)
        row["cover_sat"] = sum(p[2][1]["result"] == "sat" for p in dec)
        if picked and len(dec) == len(picked):
            tops = sorted({p[2][0] for p in dec})
            row["scope"] = "components"
            row["scope_path"] = ";".join(tops)[:240]
            row["scope_constraints"] = sum(t_new.size.get(x, 0) for x in tops)
            row["q_new"] = "sat" if row["cover_sat"] else "unsat"
            bits = [p[2][1].get("bits") for p in dec]
            num = [int(b) for b in bits if b not in (None, "", "field")]
            row["bits_new"] = min(num) if num else "field"
            row["by_new"] = "propagation" if all(p[2][1].get("by") == "propagation" for p in dec) else "smt"
            row["q_new_s"] = round(sum(p[2][1].get("wall") or 0 for p in dec), 2)
            olds = [p[2][2] for p in dec if p[2][2]]
            row["q_old"] = "sat" if any(o.get("result") == "sat" for o in olds) else \
                ("unsat" if len(olds) == len(dec) and all(o.get("result") == "unsat" for o in olds) else "unknown")
            vis, eff = [], []
            for _, _, (anc, rn_, ro_, sn_, so_) in dec:
                v, e, inef = phase1(sn_, so_, ro_, bug["slug"])
                vis.append(v)
                eff.append(e)
                ineffective = ineffective or inef
            row["bug_visible"] = 1 if 1 in vis else (0 if all(v == 0 for v in vis) else "")
            row["effective"] = "no" if "no" in eff else ("yes" if "yes" in eff else
                                ("na" if all(e == "na" for e in eff) else "unknown"))
            res_flag = row["cover_sat"] > 0
            row["residual"] = 1 if res_flag else 0
            undec = False
            row["reason"] = ""

    # ---- local evidence: each deepest changed instance (one per shape)
    seen = {}
    shapes = t_new.shapes()
    for i in deepest:
        seen.setdefault(shapes[i][1], []).append(i)
    for h, insts in list(seen.items())[:ck.get("local_max", 40)]:
        sc = Scope(t_new, insts[0], new, tpl_new, bug["slug"], "local")
        if not sc.ok:
            continue
        r = det(sc, f"local-{h[:10]}", ck["bound_bits"], ck["timeout_s"])
        smt_s += r.get("wall", 0) or 0
        row["local_checked"] += 1
        row["local_inst"] += len(insts)
        key = {"unsat": "local_unsat", "sat": "local_sat"}.get(r["result"], "local_unknown")
        row[key] += len(insts)

    # ---- Phase 3: regression on honest inputs (whole circuit, no size limit)
    over = False
    if not ineffective:
        ins = circom.input_layout(r_new, circom.read_sym(new["sym"]))
        widths = ck.get("honest_bits") or [ck["bound_bits"]]
        U = []
        for b in widths:
            n = max(1, ck["honest_random"] // len(widths))
            for t, a in circom.honest_inputs(bug, ins, n, b, f"{ck['seed']}:{b}"):
                if t == "dataset":
                    if any(x[0] == "dataset" for x in U):
                        continue
                    U.append(("dataset", a))
                else:
                    U.append((f"{t}-B{b}", a))
        row["U"] = len(U)
        bad_inputs, outs_ok = [], []
        n_out = r_old.get("n_out", 0)
        probe = ck.get("honest_probe", 12)
        for k, (tag, assign) in enumerate(U):
            # inputs that neither version accepts say nothing about regression:
            # stop early when the first `probe` inputs are all rejected by both
            if probe and k == probe and row["U_old_ok"] == 0 and row["U_new_ok"] == 0:
                row["U"] = k
                row["U_stopped"] = 1
                break
            inp = circom.inputs_json(assign)
            w_old, _ = circom.gen_witness(old, inp, P("work", "check", bug["slug"], "wit-old"))
            w_new, _ = circom.gen_witness(new, inp, P("work", "check", bug["slug"], "wit-new"))
            row["U_old_ok"] += w_old is not None
            row["U_new_ok"] += w_new is not None
            viol = circom.satisfied(r_new, w_new) if w_new is not None else 0
            o_old = tuple(w_old[1:1 + n_out]) if w_old is not None else None
            key = tuple(sorted(assign.items()))
            if (w_old is not None and w_new is None) or viol:
                bad_inputs.append((tag, key, o_old))
            elif w_old is not None and w_new is not None:
                outs_ok.append((key, o_old))
        # triage: an input that only the vulnerable version accepts reproduces
        # the bug if the vulnerable circuit maps it to the all-zero output while
        # accepted honest inputs do not, or to the output of a different input
        by_out = {}
        for inp, o in outs_ok + [(i, o) for _, i, o in bad_inputs]:
            by_out.setdefault(o, set()).add(inp)
        expl = []
        conds = _attack_if(bug["id"])
        for tag, inp, o in bad_inputs:
            why = ""
            if o is not None and n_out and all(v == 0 for v in o) and \
                    any(x is not None and any(v != 0 for v in x) for _, x in outs_ok):
                why = "zero-output"
            elif o is not None and n_out and len(by_out.get(o, ())) > 1:
                why = "collision"
            elif conds and _holds(conds, dict(inp)):
                why = "report-attack"
            expl.append((tag, why))
        # keep the rejected inputs, so each triage can be read back
        write_json(P("work", "check", bug["slug"], "rejected.json"),
                   [{"tag": t, "triage": w, "input": {k: str(v) for k, v in i}}
                    for (t, w), (_, i, _) in zip(expl, bad_inputs)])
        unexplained = [t for t, w in expl if not w]
        row["U_rejected_attack"] = sum(1 for _, w in expl if w)
        row["over_triage"] = ";".join(f"{t}:{w or 'unexplained'}" for t, w in expl)[:240]
        over = bool(unexplained)
        row["regression"] = 0 if not over else 1
        row["over_inputs"] = ";".join(unexplained[:5])

    # ---- whole-circuit sweep over component shapes
    if ck.get("sweep"):
        for side, tree, build, tpl in (("new", t_new, new, tpl_new), ("old", t_old, old, tpl_old)):
            if side == "old" and not ck.get("sweep_old", True):
                continue
            sf = P("work", "check", bug["slug"], f"sweep-{side}.json")
            s = read_json(sf) if ck.get("sweep_reuse", True) and sf.exists() else None
            if not s:
                s = sweep_shapes(tree, build, tpl, bug["slug"], side)
            smt_s += s["seconds"]
            for k, v in s.items():
                if k != "nondet_insts":
                    row[f"sw_{side}_{k}"] = v
            write_json(P("work", "check", bug["slug"], f"sweep-{side}.json"), s)

    # label of this stage alone: determinism of the fixed version and regression on U;
    # the final label (with effectiveness) is set by the label stage
    row["label"] = ("over" if over else "partial" if res_flag else "unknown" if undec else "complete")
    row["smt_seconds"] = round(smt_s, 1)
    row["seconds"] = round(time.time() - t0, 1)
    write_json(out_path, row)
    return row


def _heavy(bug):
    ck = cfg()["check"]
    return any(h and h in bug["id"] for h in ck.get("heavy_ids", []))


def _safe(item):
    try:
        return check_fix(item)
    except Exception as exc:          # keep the run going; the row says why
        import traceback
        bug = item[0]
        row = {"version": VERSION, "id": bug["id"], "slug": bug["slug"], "dsl": bug["dsl"],
               "vulnerability": bug["vulnerability"], "label": "unknown",
               "reason": f"error: {type(exc).__name__}: {exc}"[:200]}
        write_json(P("work", "check", bug["slug"], "result.json"), row)
        (P("work", "check", bug["slug"]) / "error.txt").write_text(traceback.format_exc())
        return row


def main(args):
    fixes = {r["id"]: r for r in read_csv(P("results", "02_fixes.csv"))}
    bugs = [b for b in selected(load_bugs(), args) if b["id"] in fixes and b["dsl"] == "Circom"]
    # ZKFIX_HEAVY=skip runs the ordinary fixes, =only the heavy ones (check.heavy_ids)
    mode = os.environ.get("ZKFIX_HEAVY", "")
    if mode == "skip":
        bugs = [b for b in bugs if not _heavy(b)]
    elif mode == "only":
        bugs = [b for b in bugs if _heavy(b)]
    ck = cfg()["check"]
    nj = getattr(args, "jobs", None) or ck["jobs"]
    log(f"checking {len(bugs)} Circom fixes with {nj} workers (B sweep {ck.get('bits_sweep')}, "
        f"t={ck['timeout_s']}s, SMT up to {ck.get('smt_max_constraints')} constraints, sweep={ck.get('sweep')})")
    rows = []
    items = [(b, fixes[b["id"]], getattr(args, "force", False)) for b in bugs]

    def size(it):
        try:
            return -int(float(it[1].get("n_constraints") or 0))
        except ValueError:
            return 0
    items.sort(key=size)        # largest circuits first so they do not finish last on their own
    with ProcessPoolExecutor(nj, mp_context=multiprocessing.get_context("fork")) as ex:
        for row in ex.map(_safe, items):
            rows.append(row)
            log(f"  {row['id']}: {row['label']} [{row.get('scope', '')} {row.get('scope_constraints', '')}] "
                f"old={row.get('q_old', '')}/{row.get('bits_old', '')} new={row.get('q_new', '')}/"
                f"{row.get('bits_new', '')} eff={row.get('effective', '')} "
                f"U={row.get('U_old_ok', 0)}/{row.get('U_new_ok', 0)}/{row.get('U', 0)} "
                f"{row.get('seconds', '')}s {row.get('reason', '')}")
    done = {r["id"] for r in rows}
    for b in load_bugs():
        if b["id"] in fixes and b["id"] not in done:
            old = read_json(P("work", "check", b["slug"], "result.json"))
            if old:
                rows.append(old)
    write_csv(P("results", "04_completeness.csv"), rows)
    from collections import Counter
    log("labels: " + ", ".join(f"{k}={v}" for k, v in Counter(r["label"] for r in rows).items()))
