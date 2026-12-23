"""Stage 1 (Algorithm 1, Phase 1): snapshot zkbugs, mirror project repos,
resolve (c_v, c_f) for every bug and pick the diff base c_0."""
import glob
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .common import P, ROOT, cfg, git, log, read_csv, read_json, run, selected, slug, write_csv, write_json, jobs

DSL_NAMES = {"circom": "Circom", "halo2": "Halo2", "plonky3": "Plonky3", "cairo": "Cairo",
             "bellperson": "Bellperson", "arkworks": "Arkworks", "risc0": "Risc0",
             "pil": "PIL", "gnark": "gnark"}


# ------------------------------------------------------------------ zkbugs
def zkbugs_dir():
    return P("data", "zkbugs")


def fetch_zkbugs():
    d = zkbugs_dir()
    want = cfg()["zkbugs"]["commit"]
    if not (d / ".git").exists():
        log(f"cloning zkbugs into {d}")
        run(["git", "clone", "--quiet", cfg()["zkbugs"]["url"], str(d)], timeout=1800)
    if git(d, "cat-file", "-e", want + "^{commit}", check=False).returncode != 0:
        git(d, "fetch", "--quiet", "origin", check=False, timeout=900)
    git(d, "checkout", "--quiet", "--detach", want)
    return git(d, "rev-parse", "HEAD").stdout.strip()


def load_bugs():
    """All bugs of the snapshot as flat dicts."""
    root = zkbugs_dir()
    bugs = []
    for p in sorted(glob.glob(str(root / "dataset" / "**" / "zkbugs_config.json"), recursive=True)):
        with open(p, encoding="utf-8") as fh:
            title, v = next(iter(json.load(fh).items()))
        url = v.get("Project", "").strip().rstrip("/")
        if "/releases/" in url or "/tree/" in url:
            url = "/".join(url.split("/")[:5])
        url = re.sub(r"\.git$", "", url)
        owner_repo = "/".join(url.split("/")[3:5])
        loc = v.get("Location") or {}
        rel = str(Path(p).parent.relative_to(root))
        bugs.append({
            "id": v["Id"], "slug": slug(v["Id"]), "title": title, "path": rel,
            "dsl": DSL_NAMES.get(v.get("DSL", "").lower(), v.get("DSL", "")),
            "project": url, "repo": owner_repo,
            "c_v": _commits(v.get("Commit"))[:1] and _commits(v.get("Commit"))[0],
            "c_f": ";".join(_commits(v.get("Fix Commit"))),
            "vulnerability": v.get("Vulnerability", ""), "impact": v.get("Impact", ""),
            "root_cause": v.get("Root Cause", ""),
            "loc_path": loc.get("Path", ""), "loc_function": loc.get("Function", ""),
            "loc_line": loc.get("Line", ""),
            "codebase": v.get("Codebase", ""), "direct_entrypoint": v.get("Direct Entrypoint", ""),
            "reproduced": v.get("Reproduced", ""),
            "source": json.dumps(v.get("Source", {}), ensure_ascii=False),
            "bug_id_in_source": _first(v.get("Source", {}), "Bug ID"),
        })
    return bugs


def _commits(v):
    """A config field holds one commit or a list of commits."""
    if isinstance(v, list):
        return [c.strip() for c in v if c and c.strip()]
    return [v.strip()] if v and v.strip() else []


def _first(d, key):
    if isinstance(d, dict):
        for k, val in d.items():
            if k == key:
                return val
            r = _first(val, key)
            if r:
                return r
    return ""


# ------------------------------------------------------------------ mirrors
def mirror_path(repo):
    return P("data", "repos", repo.replace("/", "__") + ".git")


def mirror(repo, url, commits):
    """Bare clone (or update) and make sure the given commits are present."""
    d = mirror_path(repo)
    if not d.exists():
        r = run(["git", "clone", "--quiet", "--bare", url + ".git", str(d)], check=False, timeout=7200)
        if r.returncode != 0:
            return {"repo": repo, "ok": False, "error": r.stderr.strip()[-300:]}
    missing = []
    for c in commits:
        if c and git(d, "cat-file", "-e", c + "^{commit}", check=False).returncode != 0:
            # GitHub serves reachable objects by SHA, including PR heads.
            git(d, "fetch", "--quiet", "origin", c, check=False, timeout=900)
            if git(d, "cat-file", "-e", c + "^{commit}", check=False).returncode != 0:
                missing.append(c)
    return {"repo": repo, "ok": True, "missing": missing}


def rev(d, c):
    if not c:
        return ""
    r = git(d, "rev-parse", "--verify", "--quiet", c + "^{commit}", check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def commit_time(d, c):
    return int(git(d, "show", "-s", "--format=%ct", c).stdout.strip())


def is_ancestor(d, a, b):
    return git(d, "merge-base", "--is-ancestor", a, b, check=False).returncode == 0


# ------------------------------------------------------------------ SearchLog
def search_log(d, bug):
    """Score commits by their message and the files they touch; return the
    best candidate or '' (Algorithm 1, SearchLog)."""
    lc = cfg()["link"]
    fixre = re.compile(lc["fix_msg_regex"])
    since = ""
    cv = rev(d, bug["c_v"])
    if cv:
        since = f"--since=@{commit_time(d, cv)}"
        until = f"--until=@{commit_time(d, cv) + lc['searchlog_window_days'] * 86400}"
    args = ["log", "--all", "--format=%H%x00%ct%x00%s%x00%b%x1e"]
    if since:
        args += [since, until]
    out = git(d, *args, check=False).stdout
    fn = (bug["loc_function"] or "").strip()
    terms = [t for t in re.split(r"[^A-Za-z0-9_]+", bug.get("bug_id_in_source", "")) if len(t) > 5]
    best, best_score = "", 0
    for rec in out.split("\x1e"):
        parts = rec.strip().split("\x00")
        if len(parts) < 3:
            continue
        sha, _, subj = parts[0], parts[1], parts[2]
        msg = subj + " " + (parts[3] if len(parts) > 3 else "")
        score = 0
        if fixre.search(msg):
            score += 1
        if fn and re.search(r"\b" + re.escape(fn) + r"\b", msg):
            score += 2
        score += min(2, sum(1 for t in terms if t.lower() in msg.lower()))
        if bug["loc_path"]:
            files = git(d, "show", "--name-only", "--format=", sha, check=False).stdout.split()
            if bug["loc_path"] in files:
                score += 2
        if score > best_score:
            best, best_score = sha, score
    return (best, best_score) if best_score >= lc["searchlog_min_score"] else ("", best_score)


# ------------------------------------------------------------------ main
def manual_links():
    """annotations/links.json: fix commits set by hand where the zkbugs commit
    is missing from the public history and SearchLog picked a wrong commit.
    Each entry names the commit and why (message, file and lines it touches)."""
    p = Path(ROOT) / "annotations" / "links.json"
    if not p.exists():
        return {}
    return {k: v for k, v in json.loads(p.read_text()).items() if not k.startswith("_")}


def link(bug):
    d = mirror_path(bug["repo"])
    row = {k: bug[k] for k in ("id", "slug", "dsl", "repo", "c_v", "c_f")}
    row.update(status="", link_method="", c0="", diff_base=cfg()["link"]["diff_base"],
               cv_is_ancestor="", commits_cv_to_cf="", fix_parents="", t_v="", t_f="",
               searchlog_score="", note="")
    if not d.exists():
        row.update(status="unlinked", note="repository not available")
        return row
    cv = rev(d, bug["c_v"])
    row["c_v"] = cv or bug["c_v"]
    other = [re.search(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})", c)
             for c in bug["c_f"].split(";") if "/commit/" in c]
    if other:
        o = other[0]
        if o and o.group(1).lower() != bug["repo"].lower():
            row.update(status="unlinked", c_f=o.group(2),
                       note=f"fix commit is in another repository ({o.group(1)})")
            return row
    cfs = [x for x in (rev(d, re.sub(r".*/commit/([0-9a-f]+).*", r"\1", c)) for c in bug["c_f"].split(";") if c) if x]
    first_fix = ""
    if len(cfs) > 1:
        # A fix spread over several commits: diff from before the earliest
        # to the latest, if they lie on one line of history.
        cfs.sort(key=lambda c: commit_time(d, c))
        if all(is_ancestor(d, a, cfs[-1]) for a in cfs[:-1]):
            first_fix = cfs[0]
            row["note"] = f"fix spread over {len(cfs)} commits"
        else:
            row["note"] = f"{len(cfs)} fix commits on different branches; latest used"
    cf = cfs[-1] if cfs else ""
    manual = manual_links().get(bug["id"])
    if manual and rev(d, manual["c_f"]):
        cf, first_fix = rev(d, manual["c_f"]), ""
        row["link_method"] = "manual"
        row["note"] = "manual: " + manual.get("reason", "")[:120]
    elif cf:
        row["link_method"] = "config"
    else:
        cand, score = search_log(d, bug)
        row["searchlog_score"] = score
        if not cand:
            row.update(status="unlinked", note="no fix commit in config or log" if not bug["c_f"] else "fix commit not found")
            return row
        cf, row["link_method"] = cand, "searchlog"
    row["c_f"] = cf
    parents = git(d, "rev-list", "--parents", "-n", "1", first_fix or cf).stdout.split()[1:]
    row["fix_parents"] = len(parents)
    row["t_f"] = commit_time(d, cf)
    if cv:
        row["t_v"] = commit_time(d, cv)
        anc = is_ancestor(d, cv, cf)
        row["cv_is_ancestor"] = int(anc)
        if anc:
            row["commits_cv_to_cf"] = int(git(d, "rev-list", "--count", f"{cv}..{cf}").stdout.strip())
    if row["diff_base"] == "vuln" and cv:
        c0 = cv if row["cv_is_ancestor"] else git(d, "merge-base", cv, cf, check=False).stdout.strip()
        if not row["cv_is_ancestor"]:
            row["note"] = "c_v not ancestor of c_f; diff against merge base"
    else:
        c0 = parents[0] if parents else ""
        if len(parents) > 1:
            row["note"] = (row["note"] + "; " if row["note"] else "") + "merge commit; diff against first parent"
    if not c0:
        row.update(status="unlinked", note="no diff base (root commit or no merge base)")
        return row
    row["c0"] = c0
    row["status"] = "linked"
    return row


def main(args):
    t0 = time.time()
    head = fetch_zkbugs()
    bugs = load_bugs()
    write_csv(P("results", "01_bugs_all.csv"), bugs)
    sel = selected(bugs, args)
    log(f"zkbugs @ {head[:12]}: {len(bugs)} bugs, {len(sel)} selected")
    repos = {}
    for b in sel:
        repos.setdefault(b["repo"], (b["project"], set()))[1].update(c for c in [b["c_v"], *b["c_f"].split(";")] if "/" not in c)
    log(f"mirroring {len(repos)} repositories with {jobs(args)} workers")
    with ThreadPoolExecutor(jobs(args)) as ex:
        res = list(ex.map(lambda kv: mirror(kv[0], kv[1][0], sorted(kv[1][1])), repos.items()))
    for r in res:
        if not r["ok"]:
            log(f"  clone failed: {r['repo']}: {r.get('error')}")
        elif r["missing"]:
            log(f"  {r['repo']}: commits not found: {', '.join(c[:10] for c in r['missing'])}")
    with ThreadPoolExecutor(jobs(args)) as ex:
        links = list(ex.map(link, sel))
    for l in links:
        # SearchLog links and fixes that do not descend from c_v are checked by hand.
        # Manual links (annotations/links.json) were checked when they were written.
        l["needs_review"] = int(l["status"] == "linked" and l["link_method"] != "manual" and
                                (l["link_method"] == "searchlog" or str(l["cv_is_ancestor"]) == "0"))
    if getattr(args, "ids", None) and P("results", "01_links.csv").exists():
        # a run on some ids replaces their rows and keeps the others
        new = {l["id"]: l for l in links}
        old = read_csv(P("results", "01_links.csv"))
        links = [new.pop(r["id"], r) for r in old] + list(new.values())
    write_csv(P("results", "01_links.csv"), links)
    write_json(P("results", "01_meta.json"), {"zkbugs_commit": head, "selected": len(sel),
                                               "repos": len(repos), "seconds": round(time.time() - t0, 1)})
    n = sum(1 for l in links if l["status"] == "linked")
    log(f"linked {n}/{len(links)} in {time.time() - t0:.0f}s, "
        f"{sum(int(l['needs_review'] or 0) for l in links)} to review by hand -> results/01_links.csv")
