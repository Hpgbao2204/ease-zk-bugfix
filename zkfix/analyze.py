"""Stage 6: tables and statistics for Section 4 from results/0*.csv.

Writes results/06_*.csv and results/06_summary.json. Nothing here edits the
inputs; rerun after any manual coding (coder sheets, confirmed follow-ups,
BR commands) to refresh the numbers.
"""
import itertools
import json
from collections import Counter, defaultdict

from .common import P, cfg, git, log, read_csv, write_csv, write_json
from .collect import mirror_path

SIZE = ["n_files", "n_hunks", "churn", "dC", "dW", "n_edits", "loc_entropy"]


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _q(xs):
    import numpy as np
    xs = [x for x in xs if x is not None]
    if not xs:
        return "", "", "", 0
    a = np.array(xs, dtype=float)
    return (round(float(np.median(a)), 3), round(float(np.percentile(a, 25)), 3),
            round(float(np.percentile(a, 75)), 3), len(xs))


def cliffs_delta(a, b):
    if not a or not b:
        return None
    gt = sum(x > y for x in a for y in b)
    lt = sum(x < y for x in a for y in b)
    return (gt - lt) / (len(a) * len(b))


def _read(name):
    f = P("results") / name
    return read_csv(f) if f.exists() else []


def dataset_table(bugs, links, fixes):
    linked = Counter(r["dsl"] for r in links if r["status"] == "linked")
    char = Counter(r["dsl"] for r in fixes)
    rows = []
    for dsl, n in Counter(b["dsl"] for b in bugs).most_common():
        rows.append({"dsl": dsl, "bugs": n,
                     "with_fix_commit": sum(1 for b in bugs if b["dsl"] == dsl and b["c_f"]),
                     "linked": linked.get(dsl, 0), "characterised": char.get(dsl, 0)})
    rows.append({"dsl": "Total", "bugs": len(bugs), "with_fix_commit": sum(1 for b in bugs if b["c_f"]),
                 "linked": sum(linked.values()), "characterised": len(fixes)})
    return rows


def size_table(fixes):
    rows = []
    groups = defaultdict(list)
    for f in fixes:
        groups[f["dsl"]].append(f)
        groups["All"].append(f)
    for g, fs in groups.items():
        for m in SIZE:
            med, q1, q3, n = _q([_num(f.get(m)) for f in fs])
            rows.append({"group": g, "measure": m, "n": n, "median": med, "q1": q1, "q3": q3})
    return rows


def locus_table(fixes):
    rows = []
    for g in sorted({f["dsl"] for f in fixes}) + ["All"]:
        fs = [f for f in fixes if g == "All" or f["dsl"] == g]
        c = Counter(f["locus"] for f in fs)
        for loc in ("C", "W", "CW", "O"):
            rows.append({"group": g, "locus": loc, "n": c.get(loc, 0),
                         "pct": round(100 * c.get(loc, 0) / len(fs), 1) if fs else ""})
    return rows


def size_by_group(fixes, key, measure):
    """Kruskal-Wallis across groups of `key` with >= 3 fixes, and Cliff's
    delta of each group against all other fixes."""
    from scipy.stats import kruskal
    groups = defaultdict(list)
    for f in fixes:
        v = _num(f.get(measure))
        if v is not None and f.get(key):
            groups[f[key]].append(v)
    groups = {k: v for k, v in groups.items() if len(v) >= 3}
    out = {"key": key, "measure": measure, "groups": {k: len(v) for k, v in groups.items()}}
    if len(groups) >= 2 and len({x for v in groups.values() for x in v}) > 1:
        h, p = kruskal(*groups.values())
        out.update({"H": round(float(h), 4), "p": float(p)})
    out["cliffs_delta_vs_rest"] = {
        k: round(cliffs_delta(v, [x for k2, v2 in groups.items() if k2 != k for x in v2]) or 0, 4)
        for k, v in groups.items()}
    return out


def survival(fixes, links, followups):
    """Kaplan-Meier estimate of P(no follow-up fix within tau days).
    Event: earliest follow-up with confirmed == 1. If nobody has confirmed
    any row yet, all candidates with a fix-like message are used and the
    estimate is marked provisional."""
    tau = cfg()["characterise"]["tau_days"]
    confirmed_any = any(r.get("confirmed", "").strip() for r in followups)
    ev = defaultdict(list)
    for r in followups:
        ok = r["confirmed"].strip() == "1" if confirmed_any else r["fix_msg"] == "1"
        if ok:
            ev[r["id"]].append(float(r["days_after_fix"]))
    lk = {r["id"]: r for r in links}
    last = {}
    T, E = [], []
    for f in fixes:
        t_f = float(lk[f["id"]]["t_f"])
        repo = f["repo"]
        if repo not in last:
            r = git(mirror_path(repo), "log", "-1", "--all", "--format=%ct", check=False)
            last[repo] = float(r.stdout.strip() or t_f)
        horizon = min(tau, (last[repo] - t_f) / 86400)
        if ev.get(f["id"]) and min(ev[f["id"]]) <= horizon:
            T.append(max(min(ev[f["id"]]), 1e-3))
            E.append(1)
        else:
            T.append(max(horizon, 1e-3))
            E.append(0)
    out = {"tau_days": tau, "n": len(T), "events": sum(E), "provisional": not confirmed_any}
    if T:
        from lifelines import KaplanMeierFitter
        km = KaplanMeierFitter().fit(T, E)
        out["S_tau"] = round(float(km.predict(tau)), 4)
        ci = km.confidence_interval_survival_function_
        at = ci[ci.index <= tau].iloc[-1] if (ci.index <= tau).any() else None
        if at is not None:
            out["S_tau_ci95"] = [round(float(at.iloc[0]), 4), round(float(at.iloc[1]), 4)]
        write_csv(P("results", "06_km_curve.csv"),
                  [{"days": round(float(t), 3), "S": round(float(s), 4)}
                   for t, s in km.survival_function_.iloc[:, 0].items()])
    return out


def br_vs_complete(tests, comp):
    from scipy.stats import fisher_exact
    lab = {r["id"]: r["label"] for r in comp}
    pairs = [(r["bug_revealing"] == "1", lab[r["id"]] == "complete") for r in tests
             if r.get("bug_revealing") in ("0", "1") and lab.get(r["id"]) in ("complete", "partial", "ineffective", "over")]
    t = [[sum(1 for b, c in pairs if b and c), sum(1 for b, c in pairs if b and not c)],
         [sum(1 for b, c in pairs if not b and c), sum(1 for b, c in pairs if not b and not c)]]
    out = {"table_[BR][complete]": t, "n": len(pairs)}
    if len(pairs) >= 2:
        odds, p = fisher_exact(t)
        out.update({"odds_ratio": None if odds != odds or odds == float("inf") else float(odds), "p": float(p)})
    return out


def main(args):
    from .collect import load_bugs
    bugs, links, fixes = load_bugs(), _read("01_links.csv"), _read("02_fixes.csv")
    followups, tests, comp = _read("02_followups.csv"), _read("05_tests.csv"), _read("04_completeness.csv")
    coder = _read("coding/coder_A.csv")
    write_csv(P("results", "06_dataset.csv"), dataset_table(bugs, links, fixes))
    write_csv(P("results", "06_size.csv"), size_table(fixes))
    write_csv(P("results", "06_locus.csv"), locus_table(fixes))
    summary = {"n_fixes": len(fixes)}
    summary["size_tests"] = [size_by_group(fixes, k, m) for k, m in
                             itertools.product(("root_cause", "vulnerability", "locus"), ("churn", "dC"))]
    summary["tests"] = {"with_tests": sum(r["has_test"] == "1" for r in fixes),
                        "with_negative_test": sum(r["has_negative_test"] == "1" for r in fixes),
                        "br_known": sum(r.get("bug_revealing") in ("0", "1") for r in tests),
                        "br_yes": sum(r.get("bug_revealing") == "1" for r in tests)}
    summary["completeness"] = dict(Counter(r["label"] for r in comp))
    summary["completeness_by_vulnerability"] = {
        v: dict(Counter(r["label"] for r in comp if r["vulnerability"] == v))
        for v in sorted({r["vulnerability"] for r in comp})}
    summary["followups"] = survival(fixes, links, followups) if fixes else {}
    summary["br_vs_complete"] = br_vs_complete(tests, comp)
    pats = Counter(p.strip() for r in coder for p in r.get("patterns", "").split(";") if p.strip())
    summary["patterns_coder_A"] = dict(pats.most_common())
    summary["clones"] = len(_read("02_clones.csv"))
    write_json(P("results", "06_summary.json"), summary)
    log(json.dumps({k: summary[k] for k in ("n_fixes", "tests", "completeness", "followups")}, default=str))
