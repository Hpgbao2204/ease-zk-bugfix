"""Stage 4b: context of the components that the sweep of stage 4 found
non-deterministic in isolation.

A component instance whose determinism query phi is sat on its own may
still be safe inside the circuit, because its caller constrains its inputs
or outputs. For every such instance (one representative per shape and
side), phi is asked again of each ancestor, from the parent up to main:

  masked     an ancestor is proven deterministic (unsat): the context rules
             the counterexample out;
  exposed    the largest ancestor that has outputs is still sat: the
             non-determinism reaches the outputs of that scope;
  undecided  no ancestor is decided before the budget runs out.

Results: results/04_context.csv (one row per shape and side) and a summary
in the log. The witnesses of exposed cases are kept in
work/check/<fix>/context/ for inspection by hand.
"""
import hashlib
import multiprocessing
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

from .common import P, cfg, log, read_csv, read_json, selected, write_csv, write_json
from .collect import load_bugs
from . import check, circom, modular


def _one(item):
    bug, side = item
    cx = cfg().get("context", {})
    ck = cfg()["check"]
    sw = read_json(P("work", "check", bug["slug"], f"sweep-{side}.json"))
    pair = read_json(P("work", "build", bug["slug"], "pair.json"))
    if not sw or not sw.get("nondet_insts") or not pair:
        return []
    build = pair[side]
    tree = modular.Tree(circom.read_r1cs(build["r1cs"]), circom.read_sym_full(build["sym"])[0])
    libs, entry = check._libs(bug, build, side)
    tpl = modular.templates_from_sources(entry, libs)
    shapes = tree.shapes()
    groups = {}
    for i in sw["nondet_insts"]:
        if i in tree.inst:
            groups.setdefault(shapes[i][1], []).append(i)
    cache, rows = {}, []
    for h, insts in groups.items():
        rep = sorted(insts)[0]
        row = {"id": bug["id"], "side": side, "inst": rep, "name": rep.rsplit(".", 1)[-1],
               "size": tree.size.get(rep, 0), "instances": len(insts), "verdict": "undecided",
               "at": "", "at_size": "", "levels": 0, "bits": "", "by": "", "seconds": 0.0}
        last_sat, prop_only = None, False
        for anc in modular.chain(rep)[1:]:
            if tree.size.get(anc, 0) > cx.get("max_constraints", 300000):
                break
            ck_key = (anc, prop_only)
            if ck_key not in cache:
                sc = check.Scope(tree, anc, build, tpl, bug["slug"], f"ctx-{side}")
                if not sc.ok:
                    cache[ck_key] = {"result": sc.why}
                else:
                    key = hashlib.sha1(f"{side}:{anc}".encode()).hexdigest()[:10]
                    # above an undecided level only propagation is tried (cheap, any size)
                    cache[ck_key] = check.det(sc, f"context/{side}-{key}{'-p' if prop_only else ''}",
                                              ck["bound_bits"], cx.get("timeout_s", 60),
                                              mem_gb=cx.get("mem_gb", 8),
                                              smt_cap=1 if prop_only else cx.get("smt_cap", 20000))
            r = cache[ck_key]
            row["levels"] += 1
            row["seconds"] += r.get("wall", 0) or 0
            if r.get("result") == "unsat":
                row.update(verdict="masked", at=anc, at_size=tree.size.get(anc, 0),
                           bits="field" if r.get("by") == "propagation" else ck["bound_bits"], by=r.get("by", ""))
                break
            if r.get("result") == "sat":
                last_sat = (anc, r)
                continue
            if r.get("result") in ("no outputs", "no-outputs", "no interface"):
                continue
            prop_only = True    # undecided: try only propagation further up
        if row["verdict"] != "masked" and last_sat:
            anc, r = last_sat
            row.update(verdict="exposed", at=anc, at_size=tree.size.get(anc, 0),
                       bits=ck["bound_bits"], by=r.get("by", ""))
            write_json(P("work", "check", bug["slug"], "context", f"exposed-{side}-{h[:10]}.json"),
                       {"inst": rep, "at": anc, "w1": r.get("w1"), "w2_out": r.get("w2_out")})
        row["seconds"] = round(row["seconds"], 2)
        rows.append(row)
    return rows


def _safe(item):
    try:
        return _one(item)
    except Exception as e:      # noqa: BLE001 - one fix must not stop the stage
        log(f"  {item[0]['id']} {item[1]}: context error {e}")
        return []


def main(args):
    fixes = {r["id"]: r for r in read_csv(P("results", "02_fixes.csv"))}
    bugs = [b for b in selected(load_bugs(), args) if b["id"] in fixes and b["dsl"] == "Circom"]
    nj = getattr(args, "jobs", None) or cfg().get("context", {}).get("jobs", 4)
    items = [(b, s) for b in bugs for s in ("new", "old")]
    log(f"context of non-deterministic components: {len(bugs)} fixes, {nj} workers")
    rows = []
    with ProcessPoolExecutor(nj, mp_context=multiprocessing.get_context("fork")) as ex:
        for rs in ex.map(_safe, items):
            rows.extend(rs)
            if rs:
                c = Counter(r["verdict"] for r in rs)
                log(f"  {rs[0]['id']} {rs[0]['side']}: " + ", ".join(f"{k}={v}" for k, v in c.items()))
    write_csv(P("results", "04_context.csv"), rows)
    for side in ("new", "old"):
        c = Counter()
        for r in rows:
            if r["side"] == side:
                c[r["verdict"]] += int(r["instances"])
        log(f"{side}: instances " + ", ".join(f"{k}={v}" for k, v in c.items()))
