"""Stage 3: rule-based pre-labelling of fix patterns (Algorithm 2) and the
coding sheet results/coding/coding.csv."""
import re
from collections import Counter
from pathlib import Path

from .common import P, cfg, log, read_csv, read_json, write_csv

SHEET_FIELDS = ["id", "dsl", "repo", "commit_url", "zkbugs_root_cause", "vulnerability", "locus",
                "prelabels", "coverage", "queue",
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
    # Coding sheet. An existing sheet is never overwritten: new fixes are
    # appended, coded rows are kept as they are.
    path = P("results", "coding", "coding.csv")
    existing = {r["id"]: r for r in read_csv(path)} if path.exists() else {}
    out = []
    for r in rows:
        if r["id"] in existing:
            out.append(existing[r["id"]])
            continue
        out.append({**r, "patterns": "", "root_cause": "", "tangled": "", "notes": ""})
    write_csv(path, out, SHEET_FIELDS)
    n_open = sum(r["queue"] == "open-coding" for r in rows)
    log(f"{len(rows)} fixes pre-labelled, {n_open} routed to open coding; coding sheet in {path}")
