"""Stage 5: tests shipped with fixes.

Static part (always): per fix, whether the fix commit adds or changes tests,
how many test lines it adds, and whether a test hunk looks like a negative
test (expects the prover or verifier to fail) -> results/05_tests.csv.

Dynamic part (optional): a fix's tests are bug-revealing (BR) when they fail
on the vulnerable version and pass on the fixed version. Because every project
has its own test runner, the command is given by hand in
results/coding/br_commands.csv (columns: id, setup, cmd, timeout_s). For each
listed fix two trees are exported from the mirror: c0 with the test files of
c_f copied over it, and c_f itself; setup and cmd run in both.
BR = 1 if cmd fails on the first tree and passes on the second.
"""
import shutil
import subprocess

from .common import P, log, read_csv, run, write_csv, slug as _slug
from .collect import mirror_path


def _export(repo, commit, dst):
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    a = subprocess.run(["git", "-C", str(mirror_path(repo)), "archive", commit], stdout=subprocess.PIPE, check=True)
    subprocess.run(["tar", "-x", "-C", str(dst)], input=a.stdout, check=True)


def _test_files(fixid):
    import json
    f = P("work", "fixes") / f"{_slug(fixid)}.json"
    if not f.exists():
        return []
    d = json.loads(f.read_text())
    return sorted({h["file"] for h in d["hunks"] if h["side"] == "T"})


def br_run(fix, spec):
    root = P("work", "br", fix["slug"])
    old, new = root / "c0+tests", root / "c_f"
    _export(fix["repo"], fix["c0"], old)
    _export(fix["repo"], fix["c_f"].split(";")[-1], new)
    for f in _test_files(fix["id"]):
        src = new / f
        if src.exists():
            (old / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, old / f)
    t = int(spec.get("timeout_s") or 1800)
    out = {}
    for name, d in (("old", old), ("new", new)):
        if spec.get("setup"):
            run(["bash", "-c", spec["setup"]], cwd=d, timeout=t, check=False)
        r = run(["bash", "-c", spec["cmd"]], cwd=d, timeout=t, check=False)
        out[name] = r.returncode
        (root / f"{name}.log").write_text((r.stdout or "") + (r.stderr or ""))
    br = int(out["old"] != 0 and out["new"] == 0)
    return {"br_old_rc": out["old"], "br_new_rc": out["new"], "bug_revealing": br}


def main(args):
    fixes = read_csv(P("results", "02_fixes.csv"))
    spec_file = P("results", "coding") / "br_commands.csv"
    specs = {r["id"]: r for r in (read_csv(spec_file) if spec_file.exists() else [])
             if r.get("cmd", "").strip()}
    rows = []
    for f in fixes:
        row = {k: f[k] for k in ("id", "slug", "dsl", "repo", "has_test", "test_lines_added",
                                 "negative_test_hunks", "has_negative_test")}
        row.update({"br_old_rc": "", "br_new_rc": "", "bug_revealing": ""})
        if f["id"] in specs and f.get("has_test") == "1":
            log(f"  BR run {f['id']}")
            try:
                row.update(br_run(f, specs[f["id"]]))
            except Exception as e:      # noqa: BLE001
                row["bug_revealing"] = ""
                log(f"    failed: {e}")
        rows.append(row)
    write_csv(P("results", "05_tests.csv"), rows)
    tmpl = P("results", "coding") / "br_commands.csv"
    if not tmpl.exists():
        write_csv(tmpl, [{"id": f["id"], "setup": "", "cmd": "", "timeout_s": ""}
                         for f in fixes if f.get("has_test") == "1"])
    n = sum(r["has_test"] == "1" for r in rows)
    log(f"{len(rows)} fixes, {n} with tests, {len(specs)} BR commands given")
