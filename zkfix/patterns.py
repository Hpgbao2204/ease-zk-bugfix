"""Stage 3: rule-based pre-labelling of fix patterns (Algorithm 2), coding
sheets for two coders, and Cohen's kappa (Eq. kappa)."""
import random
import re
from collections import Counter
from pathlib import Path

from .common import P, cfg, log, read_csv, read_json, write_csv

SHEET_FIELDS = ["id", "dsl", "repo", "commit_url", "zkbugs_root_cause", "vulnerability", "locus",
                "prelabels", "coverage", "queue", "calibration",
                "patterns", "root_cause", "tangled", "notes"]


def prelabel(fix_json, rules, eta):
    dsl = fix_json["fix"]["dsl"]
    E = [e for e in fix_json["edits"]]
    hit = Counter()
    explained = 0
    for e in E:
        matched = False
        for r in rules:
            if r["dsl"] != dsl:
                continue
            pre_ok = (e["pre"] is None) if r["pre"] == "" else (e["pre"] is not None and re.search(r["pre"], e["pre"]))
            post_ok = (e["post"] is None) if r["post"] == "" else (e["post"] is not None and re.search(r["post"], e["post"]))
            if pre_ok and post_ok:
                hit[r["pattern"]] += 1
                matched = True
        explained += matched
    cov = explained / len(E) if E else 0.0
    labels = sorted(hit)
    queue = "open-coding" if (not labels or cov < eta) else "review"
    return labels, round(cov, 4), queue, dict(hit), len(E)


def main(args):
    pc = cfg()["prelabel"]
    fixes = read_csv(P("results", "02_fixes.csv"))
    rows = []
    for f in fixes:
        fj = read_json(P("work", "fixes", f"{f['slug']}.json"))
        if not fj:
            continue
        labels, cov, queue, hit, n = prelabel(fj, pc["rules"], pc["eta"])
        rows.append({"id": f["id"], "dsl": f["dsl"], "repo": f["repo"],
                     "commit_url": f"https://github.com/{f['repo']}/commit/{f['c_f']}",
                     "zkbugs_root_cause": f["root_cause"], "vulnerability": f["vulnerability"],
                     "locus": f["locus"], "prelabels": labels, "coverage": cov, "queue": queue,
                     "edits": n, "hits": ";".join(f"{k}:{v}" for k, v in sorted(hit.items()))})
    write_csv(P("results", "03_prelabels.csv"), rows)
    # Calibration sample (seeded) and coding sheets. Existing sheets are never
    # overwritten: new fixes are appended, coded rows are kept as they are.
    rnd = random.Random(pc["seed"])
    ids = sorted(r["id"] for r in rows)
    k = round(len(ids) * pc["calibration_share"])
    calib = set(rnd.sample(ids, k)) if ids else set()
    for coder in ("A", "B"):
        path = P("results", "coding", f"coder_{coder}.csv")
        existing = {r["id"]: r for r in read_csv(path)} if path.exists() else {}
        out = []
        for r in rows:
            if r["id"] in existing:
                out.append(existing[r["id"]])
                continue
            if coder == "B" and r["id"] not in calib:
                continue        # coder B codes the calibration sample only
            out.append({**r, "calibration": int(r["id"] in calib), "patterns": "", "root_cause": "",
                        "tangled": "", "notes": ""})
        write_csv(path, out, SHEET_FIELDS)
    n_open = sum(r["queue"] == "open-coding" for r in rows)
    log(f"{len(rows)} fixes pre-labelled, {n_open} routed to open coding, calibration sample {k}; "
        f"coding sheets in results/coding/")


# ------------------------------------------------------------------ kappa
def cohen_kappa(a, b):
    """Eq. kappa for two equally long lists of nominal labels."""
    N = len(a)
    if N == 0:
        return float("nan")
    po = sum(x == y for x, y in zip(a, b)) / N
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] / N * cb[k] / N for k in set(ca) | set(cb))
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def kappa_main(args):
    A = {r["id"]: r for r in read_csv(P("results", "coding", "coder_A.csv"))}
    B = {r["id"]: r for r in read_csv(P("results", "coding", "coder_B.csv"))}
    both = [i for i in B if i in A and A[i]["patterns"].strip() and B[i]["patterns"].strip()]
    if not both:
        log("no calibration rows coded by both coders yet")
        return
    split = lambda s: sorted(x.strip() for x in re.split(r"[;,]", s) if x.strip())
    prim_a = [split(A[i]["patterns"])[0] for i in both]
    prim_b = [split(B[i]["patterns"])[0] for i in both]
    root_a = [A[i]["root_cause"].strip() for i in both]
    root_b = [B[i]["root_cause"].strip() for i in both]
    pats = sorted({p for i in both for p in split(A[i]["patterns"]) + split(B[i]["patterns"])})
    per = {}
    for p in pats:
        per[p] = cohen_kappa([p in split(A[i]["patterns"]) for i in both],
                             [p in split(B[i]["patterns"]) for i in both])
    rows = [{"measure": "primary pattern", "n": len(both), "kappa": round(cohen_kappa(prim_a, prim_b), 4)},
            {"measure": "root cause", "n": len(both), "kappa": round(cohen_kappa(root_a, root_b), 4)}]
    rows += [{"measure": f"pattern:{p}", "n": len(both), "kappa": round(v, 4)} for p, v in per.items()]
    write_csv(P("results", "03_kappa.csv"), rows)
    for r in rows[:2]:
        log(f"kappa {r['measure']}: {r['kappa']} (n={r['n']})")
