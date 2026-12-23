"""Stage 2 (Algorithm 1, Phases 2-3): classify hunks (C/W/CW/T/O), measure
size and locality (Eqs. churn, entropy, dc, dw, locus), find template clones
(Eq. clone) and follow-up commits within tau."""
import difflib
import multiprocessing
import math
import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

from .common import P, cfg, git, log, read_csv, read_json, rules_for, selected, write_csv, write_json, jobs
from .collect import load_bugs, mirror_path

# ------------------------------------------------------------------ parsing
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text):
    files, cur, h = [], None, None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur = {"old": None, "new": None, "binary": False, "hunks": []}
            files.append(cur)
            h = None
        elif cur is None:
            continue
        elif line.startswith("--- "):
            cur["old"] = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("+++ "):
            cur["new"] = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("Binary files"):
            cur["binary"] = True
        elif line.startswith("rename from "):
            cur["old"] = line[12:]
        elif line.startswith("rename to "):
            cur["new"] = line[10:]
        elif line.startswith("@@"):
            m = HUNK_RE.match(line)
            h = {"old_start": int(m.group(1)), "new_start": int(m.group(3)), "del": [], "add": []}
            cur["hunks"].append(h)
            o, n = h["old_start"], h["new_start"]
            h["_o"], h["_n"] = o, n
        elif h is not None and line[:1] == "-":
            h["del"].append((h["_o"], line[1:]))
            h["_o"] += 1
        elif h is not None and line[:1] == "+":
            h["add"].append((h["_n"], line[1:]))
            h["_n"] += 1
    for f in files:
        f["path"] = f["new"] or f["old"] or ""
    return files


def strip_comments(text):
    """Remove // and /* */ comments, keep line structure."""
    out, i, n, in_block = [], 0, len(text), False
    buf = []
    while i < n:
        ch = text[i]
        if in_block:
            if text.startswith("*/", i):
                in_block, i = False, i + 2
                continue
            if ch == "\n":
                buf.append("\n")
            i += 1
            continue
        if text.startswith("/*", i):
            in_block, i = True, i + 2
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"' and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            buf.append(text[i:j + 1])
            i = j + 1
            continue
        buf.append(ch)
        i += 1
    return "".join(buf).split("\n")


def unit_map(lines, unit_re):
    """For every line (1-based), the enclosing (kind, name) or None."""
    rx = re.compile(unit_re)
    res = [None] * (len(lines) + 2)
    depth, stack, pending = 0, [], None
    for i, line in enumerate(lines, 1):
        m = rx.match(line)
        if m:
            pending = (m.group(1), m.group(2))
        for ch in line:
            if ch == "{":
                depth += 1
                if pending:
                    stack.append((depth, pending))
                    pending = None
            elif ch == "}":
                if stack and stack[-1][0] == depth:
                    stack.pop()
                depth -= 1
        cur = stack[-1][1] if stack else pending
        if m and not cur:
            cur = (m.group(1), m.group(2))
        res[i] = cur
    return res


class FileCache:
    def __init__(self, repo_dir):
        self.d = repo_dir
        self.cache = {}

    def lines(self, commit, path):
        key = (commit, path)
        if key not in self.cache:
            r = git(self.d, "show", f"{commit}:{path}", check=False, text=False)
            txt = r.stdout.decode("utf-8", "replace") if r.returncode == 0 else ""
            self.cache[key] = strip_comments(txt)
        return self.cache[key]


# ------------------------------------------------------------------ classify
def _any(patterns, s):
    return any(re.search(p, s) for p in patterns)


def classify_stmt(stmt, unit, rules):
    c = _any(rules["constraint"], stmt)
    w = _any(rules["witness"], stmt) or (unit is not None and unit[0] in rules.get("witness_units", []))
    return c, w


def edit_script(dels, adds):
    """Pair deleted and inserted statements of one hunk into edit actions
    (n-, n+); whitespace-only changes are dropped."""
    a = [(ln, t.strip()) for ln, t in dels if t.strip()]
    b = [(ln, t.strip()) for ln, t in adds if t.strip()]
    sm = difflib.SequenceMatcher(None, [x[1] for x in a], [x[1] for x in b], autojunk=False)
    edits = []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        da, db = a[i1:i2], b[j1:j2]
        for k in range(max(len(da), len(db))):
            edits.append((da[k] if k < len(da) else None, db[k] if k < len(db) else None))
    return edits


def characterise_bug(bug, link):
    d = mirror_path(bug["repo"])
    ccfg = cfg()["characterise"]
    rules = rules_for(bug["dsl"])
    exts = tuple(rules["ext"])
    gen_re, test_re = re.compile(ccfg["generated_regex"]), re.compile(ccfg["test_regex"])
    neg_re = re.compile(ccfg["negative_test_regex"])
    c0, cf = link["c0"], link["c_f"]
    diff = git(d, "diff", "--no-color", "--no-ext-diff", "-U0", "-M", c0, cf).stdout
    files = parse_diff(diff)
    fc = FileCache(d)
    umaps = {}

    def umap(commit, path):
        k = (commit, path)
        if k not in umaps:
            umaps[k] = unit_map(fc.lines(commit, path), rules["unit"])
        return umaps[k]

    hunks, edits, units = [], [], set()
    test_lines_added, neg_tests = 0, 0
    for f in files:
        path = f["path"]
        if f["binary"]:
            hunks.append({"file": path, "side": "G", "add": 0, "del": 0})
            continue
        is_test = bool(test_re.search(path))
        is_gen = bool(gen_re.search(path))
        is_src = path.endswith(exts)
        for h in f["hunks"]:
            row = {"file": path, "add": len(h["add"]), "del": len(h["del"]),
                   "old_start": h["old_start"], "new_start": h["new_start"]}
            if is_gen:
                row["side"] = "G"
            elif is_test:
                row["side"] = "T"
                test_lines_added += len(h["add"])
                if any(neg_re.search(t) for _, t in h["add"]):
                    neg_tests += 1
            elif not is_src:
                row["side"] = "O"
            else:
                old_l = fc.lines(c0, f["old"]) if f["old"] else []
                new_l = fc.lines(cf, f["new"]) if f["new"] else []
                um_old = umap(c0, f["old"]) if f["old"] else []
                um_new = umap(cf, f["new"]) if f["new"] else []
                dels = [(ln, old_l[ln - 1] if ln - 1 < len(old_l) else "") for ln, _ in h["del"]]
                adds = [(ln, new_l[ln - 1] if ln - 1 < len(new_l) else "") for ln, _ in h["add"]]
                hc = hw = False
                for e_del, e_add in edit_script(dels, adds):
                    u_del = um_old[e_del[0]] if e_del and e_del[0] < len(um_old) else None
                    u_add = um_new[e_add[0]] if e_add and e_add[0] < len(um_new) else None
                    c1, w1 = classify_stmt(e_del[1], u_del, rules) if e_del else (False, False)
                    c2, w2 = classify_stmt(e_add[1], u_add, rules) if e_add else (False, False)
                    unit = u_add or u_del
                    e = {"file": path, "pre": e_del[1] if e_del else None, "post": e_add[1] if e_add else None,
                         "unit": f"{path}::{unit[1]}" if unit else f"{path}::<top>",
                         "unit_kind": unit[0] if unit else "", "C": c1 or c2, "W": w1 or w2}
                    edits.append(e)
                    hc |= e["C"]
                    hw |= e["W"]
                    if unit:
                        units.add(e["unit"])
                row["side"] = "CW" if hc and hw else "C" if hc else "W" if hw else "O"
            hunks.append(row)

    core = [h for h in hunks if h["side"] not in ("T", "G")]
    churn = sum(h["add"] + h["del"] for h in core)
    per_file = Counter(h["file"] for h in core)
    H = sum(per_file.values())
    entropy = -sum((v / H) * math.log2(v / H) for v in per_file.values()) if H else 0.0
    dW = sum(1 for e in edits if e["W"])
    dC_src = sum(1 for e in edits if e["C"])
    sides = Counter(h["side"] for h in hunks)
    fix = {
        "id": bug["id"], "slug": bug["slug"], "dsl": bug["dsl"], "repo": bug["repo"],
        "c0": c0, "c_f": cf, "n_files": len(per_file), "n_hunks": len(core),
        "hunks_C": sides["C"], "hunks_W": sides["W"], "hunks_CW": sides["CW"], "hunks_O": sides["O"],
        "hunks_T": sides["T"], "hunks_G": sides["G"], "churn": churn, "loc_entropy": round(entropy, 4),
        "dW": dW, "dC_src": dC_src, "n_edits": len(edits), "units": sorted(units),
        "has_test": int(sides["T"] > 0), "test_lines_added": test_lines_added,
        "negative_test_hunks": neg_tests, "has_negative_test": int(neg_tests > 0),
        "vulnerability": bug["vulnerability"], "root_cause": bug["root_cause"],
    }
    # R1CS delta for Circom
    fix.update({"dC_r1cs": "", "n_constraints": "", "r1cs_status": "", "patch_method": ""})
    if bug["dsl"] == "Circom" and ccfg["compile_r1cs"]:
        from . import circom
        pair = circom.build_pair(bug, link)
        fix["patch_method"] = pair.get("patch_method", "")
        if pair.get("old", {}) and pair["old"].get("ok") and pair.get("new", {}) and pair["new"].get("ok"):
            dc = circom.delta_c(pair["old"], pair["new"])
            fix.update({"dC_r1cs": dc["dC"], "dC_added": dc["dC_added"], "dC_removed": dc["dC_removed"],
                        "n_constraints": dc["n_constraints_new"], "n_constraints_old": dc["n_constraints_old"],
                        "r1cs_status": "ok"})
        else:
            err = pair.get("error") or (pair.get("old") or {}).get("error") or (pair.get("new") or {}).get("error")
            which = "old" if not (pair.get("old") or {}).get("ok") else "new"
            fix["r1cs_status"] = f"fail-{which}: {err}"
    dC = fix["dC_r1cs"] if fix["dC_r1cs"] != "" else dC_src
    fix["dC"] = dC
    fix["dC_method"] = "r1cs" if fix["dC_r1cs"] != "" else "source"
    fix["rho"] = round(dC / max(1, fix["n_constraints"] or 0), 6) if fix["n_constraints"] != "" else ""
    fix["locus"] = "C" if dC > 0 and dW == 0 else "W" if dC == 0 and dW > 0 else "CW" if dC > 0 and dW > 0 else "O"
    write_json(P("work", "fixes", f"{bug['slug']}.json"), {"fix": fix, "hunks": hunks, "edits": edits})
    return fix


# ------------------------------------------------------------------ clones
CONS_RE = re.compile(r"(===|<==|==>)")


def norm_stmt(s):
    s = re.sub(r"\b\d+\b", "N", s)
    s = re.sub(r"\b[A-Za-z_]\w*\b", lambda m: m.group(0) if m.group(0) in ("N",) else "v", s)
    return re.sub(r"\s+", "", s)


def template_constraints(d, commit):
    """Per Circom template at a commit: multiset of normalised constraint
    statements (source-level nf)."""
    out = {}
    exc = re.compile(cfg()["characterise"]["generated_regex"])
    files = [f for f in git(d, "ls-tree", "-r", "--name-only", commit).stdout.splitlines()
             if f.endswith(".circom") and not exc.search(f)]
    rx = cfg()["rules"]["Circom"]["unit"]
    for f in files:
        lines = strip_comments(git(d, "show", f"{commit}:{f}", check=False).stdout)
        um = unit_map(lines, rx)
        for i, line in enumerate(lines, 1):
            u = um[i]
            if u and u[0] == "template" and CONS_RE.search(line):
                out.setdefault(f"{f}::{u[1]}", Counter())[norm_stmt(line)] += 1
    return out


def jaccard(a, b):
    inter = sum((a & b).values())
    union = sum((a | b).values())
    return inter / union if union else 0.0


def find_clones(bug, fix):
    if bug["dsl"] != "Circom" or not fix["units"]:
        return []
    ccfg = cfg()["characterise"]
    d = mirror_path(bug["repo"])
    tc = template_constraints(d, fix["c_f"])
    out = []
    for u in fix["units"]:
        if u not in tc or sum(tc[u].values()) < ccfg["clone_min_constraints"]:
            continue
        for v, ms in tc.items():
            if v == u or sum(ms.values()) < ccfg["clone_min_constraints"]:
                continue
            j = jaccard(tc[u], ms)
            if j >= ccfg["theta"]:
                out.append({"id": bug["id"], "unit": u, "clone": v, "jaccard": round(j, 4)})
    return out


# ------------------------------------------------------------------ follow-ups
def followups(bug, fix, clones):
    d = mirror_path(bug["repo"])
    ccfg = cfg()["characterise"]
    fixre = re.compile(cfg()["link"]["fix_msg_regex"])
    rules = rules_for(bug["dsl"])
    tf = int(git(d, "show", "-s", "--format=%ct", fix["c_f"]).stdout.strip())
    horizon = tf + ccfg["tau_days"] * 86400
    targets = set(fix["units"]) | {c["clone"] for c in clones}
    tfiles = {t.split("::")[0] for t in targets}
    if not tfiles:
        return []
    log_out = git(d, "log", "--all", "--no-merges", "--format=%H%x00%ct%x00%s", f"--since=@{tf + 1}",
                  f"--until=@{horizon}", "--not", fix["c_f"], "--", *sorted(tfiles), check=False).stdout
    out = []
    fc = FileCache(d)
    for line in log_out.splitlines():
        sha, ct, subj = line.split("\x00", 2)
        diff = git(d, "diff", "--no-color", "-U0", f"{sha}^", sha, "--", *sorted(tfiles), check=False).stdout
        hit = set()
        for f in parse_diff(diff):
            for h in f["hunks"]:
                if f["new"]:
                    um = unit_map(fc.lines(sha, f["new"]), rules["unit"])
                    for ln, _ in h["add"]:
                        if ln < len(um) and um[ln] and f"{f['new']}::{um[ln][1]}" in targets:
                            hit.add(f"{f['new']}::{um[ln][1]}")
                if f["old"]:
                    um = unit_map(fc.lines(sha + "^", f["old"]), rules["unit"])
                    for ln, _ in h["del"]:
                        if ln < len(um) and um[ln] and f"{f['old']}::{um[ln][1]}" in targets:
                            hit.add(f"{f['old']}::{um[ln][1]}")
        if hit:
            out.append({"id": bug["id"], "commit": sha, "days_after_fix": round((int(ct) - tf) / 86400, 2),
                        "fix_msg": int(bool(fixre.search(subj))), "units_hit": sorted(hit),
                        "subject": subj[:160], "confirmed": ""})
    return out


# ------------------------------------------------------------------ main
def _work(item):
    bug, link, force = item
    cache = P("work", "fixes", f"{bug['slug']}.json")
    try:
        cached = read_json(cache) if not force else None
        if cached and cached["fix"].get("c_f") != link["c_f"]:
            cached = None          # the link changed since this cache was written
        fix = cached["fix"] if cached else characterise_bug(bug, link)
        cl = find_clones(bug, fix)
        fu = followups(bug, fix, cl)
        return fix, cl, fu, None
    except Exception as exc:  # keep going; the error is reported per bug
        return None, [], [], f"{bug['id']}: {type(exc).__name__}: {exc}"


def main(args):
    t0 = time.time()
    links = {r["id"]: r for r in read_csv(P("results", "01_links.csv"))}
    bugs = [b for b in selected(load_bugs(), args) if links.get(b["id"], {}).get("status") == "linked"]
    if cfg()["characterise"]["compile_r1cs"] and any(b["dsl"] == "Circom" for b in bugs):
        from . import circom
        log("preparing Circom codebases")
        circom.ensure_codebases([b for b in bugs if b["dsl"] == "Circom"])
    log(f"characterising {len(bugs)} linked fixes with {jobs(args)} workers")
    fixes, clones, fus, errors = [], [], [], []
    items = [(b, links[b["id"]], getattr(args, "force", False)) for b in bugs]
    with ProcessPoolExecutor(jobs(args), mp_context=multiprocessing.get_context("fork")) as ex:
        for fix, cl, fu, err in ex.map(_work, items):
            if err:
                errors.append(err)
                log("  ERROR " + err)
                continue
            fixes.append(fix)
            clones += cl
            fus += fu
            log(f"  {fix['id']}: locus={fix['locus']} dC={fix['dC']}({fix['dC_method']}) dW={fix['dW']} "
                f"churn={fix['churn']} r1cs={fix['r1cs_status'][:60]}")
    if getattr(args, "ids", None) and P("results", "02_fixes.csv").exists():
        # a run on some ids replaces their rows and keeps the others
        done = {f["id"] for f in fixes} | {b["id"] for b in bugs}
        fixes = [r for r in read_csv(P("results", "02_fixes.csv")) if r["id"] not in done] + fixes
        clones = [r for r in read_csv(P("results", "02_clones.csv")) if r["id"] not in done] + clones
        fp = P("results", "02_followups.csv")
        if fp.exists():
            fus = [r for r in read_csv(fp) if r["id"] not in done] + fus
    write_csv(P("results", "02_fixes.csv"), fixes)
    write_csv(P("results", "02_clones.csv"), clones, ["id", "unit", "clone", "jaccard"])
    # Keep manual confirmations already entered in 02_followups.csv.
    old = {}
    fpath = P("results", "02_followups.csv")
    if fpath.exists():
        old = {(r["id"], r["commit"]): r.get("confirmed", "") for r in read_csv(fpath)}
    for r in fus:
        r["confirmed"] = old.get((r["id"], r["commit"]), "")
    write_csv(fpath, fus, ["id", "commit", "days_after_fix", "fix_msg", "units_hit", "subject", "confirmed"])
    write_json(P("results", "02_meta.json"), {"fixes": len(fixes), "errors": errors,
                                               "seconds": round(time.time() - t0, 1)})
    log(f"done: {len(fixes)} fixes, {len(clones)} clone pairs, {len(fus)} follow-up candidates, "
        f"{len(errors)} errors")
