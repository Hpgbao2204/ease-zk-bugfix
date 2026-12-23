"""Stage 4c: export every solver query and every build of stage 4.

results/04_queries.csv  one row per query result in work/check/<fix>/
                        (phase, side, width, result, how it was decided,
                        size and wall-clock time), for query-level plots.
results/04_builds.csv   one row per compiled version (compiler, fallback,
                        error of a failed build).
"""
import json

from .common import P, log, read_csv, read_json, write_csv
from .collect import load_bugs


def _phase(tag):
    for p in ("det-new", "det-old", "cover-new", "cover-old", "local", "sweep-new", "sweep-old",
              "extend", "context/new", "context/old"):
        if tag.startswith(p):
            return p.replace("/", "-")
    return tag.split("-")[0]


def main(args):
    fixes = {r["id"] for r in read_csv(P("results", "02_fixes.csv"))}
    rows, builds = [], []
    for b in load_bugs():
        if b["id"] not in fixes or b["dsl"] != "Circom":
            continue
        d = P("work", "check", b["slug"])
        for f in sorted(d.rglob("*.result.json")) if d.exists() else []:
            try:
                r = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
            tag = str(f.relative_to(d))[:-len(".result.json")]
            width = ""
            if "-B" in tag:
                tail = tag.rsplit("-B", 1)[1].split("-")[0]
                width = tail if tail.isdigit() else ""
            rows.append({"id": b["id"], "tag": tag, "phase": _phase(tag), "bits": width,
                         "result": r.get("result", ""), "by": r.get("by", ""),
                         "constraints": r.get("constraints", ""), "wires": r.get("wires", ""),
                         "unique": r.get("unique", ""), "outputs": r.get("outputs", ""),
                         "solver_s": r.get("seconds", ""), "prop_s": r.get("t_prop", ""),
                         "error": (r.get("error") or "")[:80]})
        pair = read_json(P("work", "build", b["slug"], "pair.json")) or {}
        for side in ("old", "new"):
            x = pair.get(side) or {}
            builds.append({"id": b["id"], "side": side, "ok": int(bool(x.get("ok"))),
                           "compiler": x.get("compiler", ""), "fallback": x.get("fallback", ""),
                           "error": " ".join(str(x.get("error", "")).split())[:300]})
    write_csv(P("results", "04_queries.csv"), rows)
    write_csv(P("results", "04_builds.csv"), builds)
    log(f"exported {len(rows)} queries and {len(builds)} builds")
