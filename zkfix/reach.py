"""Stage 3b: make the fixed build reach the patched code.

The zkbugs direct entrypoint of a bug is written against the vulnerable
codebase. For some fixes the vulnerable and the fixed build compile to the
same R1CS: the entrypoint never instantiates the code that the fix changes.
Such a fix cannot be judged, so this stage tries two ways to reach the
patched code, in order, and keeps the first whose builds differ.

range   The fixing commit alone may leave the reached templates unchanged
        when the fix spans several commits of one pull request. The fixed
        codebase is rebuilt from the whole range c_v..c_f of the link.
entry   The entrypoint instantiates a caller or a copy of the patched
        template. A pair of entrypoints in annotations/entries/<slug>/ is
        compiled instead: entry.circom against both codebases (the reached
        template is the project's own), or old.circom against the vulnerable
        and new.circom against the fixed codebase (the zkbugs entrypoint
        inlines the vulnerable template, and new.circom is the same file with
        the fix diff applied to that copy). README.md in that folder says
        which template is reached and why.

focus   A fix whose builds differ but for which no input fits the whole
        circuit gets a small wrapper around the patched statement in
        annotations/entries/<slug>/focus/ (same file names as above, plus
        input.json). It is compiled to work/build/<slug>/pair-focus.json and
        used by the replay stage for Phase 1 only.

A reached pair replaces work/build/<slug>/pair.json (the direct build stays
in pair-direct.json) and drops the cached check and replay results of that
fix, so the next `check` and `replay` runs redo only these fixes. A fix that
no way reaches keeps its direct build and is reported as unreached.

  python -m zkfix reach [--ids ...] [--jobs N] [--force]
"""
import shutil
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .common import P, ROOT, cfg, log, read_csv, read_json, selected, write_csv, write_json
from .collect import load_bugs
from . import circom


def _same(a, b):
    return Path(a["r1cs"]).read_bytes() == Path(b["r1cs"]).read_bytes()


def _ok(x):
    return bool(x) and x.get("ok")


def _drop_caches(slug):
    for d in (P("work", "check", slug), P("work", "replay", slug)):
        if d.exists():
            shutil.rmtree(d)


def _entries(ed):
    """(old entry, new entry, kind) of an entry folder, or None."""
    if (ed / "old.circom").exists() and (ed / "new.circom").exists():
        return ed / "old.circom", ed / "new.circom", "copy"
    if (ed / "entry.circom").exists():
        return ed / "entry.circom", ed / "entry.circom", "caller"
    return None


def _codebases(bug, link):
    cb = Path(circom.zkbugs_dir()) / bug["codebase"]
    rng = link.get("c_v") != link.get("c0") and str(link.get("cv_is_ancestor")) == "1"
    fcb, _ = circom.fixed_codebase(bug, link, base="c_v" if rng else "c0")
    return cb, fcb


def _focus(bug, link, out, force):
    ed = Path(ROOT) / "annotations" / "entries" / bug["slug"] / "focus"
    es = _entries(ed) if ed.exists() else None
    if es is None:
        return ""
    if not force and _ok((read_json(out / "pair-focus.json") or {}).get("new")):
        return "focus"
    cb, fcb = _codebases(bug, link)
    old = circom.compile_entry(bug, cb, out / "old-focus", entry=es[0])
    new = circom.compile_entry(bug, fcb, out / "new-focus", entry=es[1])
    write_json(out / "pair-focus.json", {"old": old, "new": new, "entry_kind": es[2]})
    rd = P("work", "replay", bug["slug"])
    if rd.exists():
        shutil.rmtree(rd)
    if not (_ok(old) and _ok(new)):
        return "focus build failed: " + (old.get("error", "") if not _ok(old) else new.get("error", ""))[:120]
    return "focus" if not _same(old, new) else "focus identical"


def reach_fix(item):
    bug, link, force = item
    out = P("work", "build", bug["slug"])
    row0 = _focus(bug, link, out, force)
    direct = read_json(out / "pair-direct.json") or read_json(out / "pair.json")
    if direct and direct.get("c_f", "" if link.get("link_method") == "manual" else link.get("c_f")) != link.get("c_f"):
        # built for another fix commit (the link changed): rebuild the direct pair
        (out / "pair-direct.json").unlink(missing_ok=True)
        direct = circom.build_pair(bug, link, force=True)
        _drop_caches(bug["slug"])
    row = {"id": bug["id"], "slug": bug["slug"], "direct": "", "method": "", "focus": row0, "note": ""}
    if not direct or not _ok(direct.get("old")) or not _ok(direct.get("new")):
        row["direct"] = "not compiled"
        return row
    if not _same(direct["old"], direct["new"]):
        row["direct"], row["method"] = "differs", "direct"
        return row
    row["direct"] = "identical"
    cached = read_json(out / "pair.json") or {}
    if not force and cached.get("reach") and not _same(cached["old"], cached["new"]):
        row["method"] = cached["reach"]
        return row
    write_json(out / "pair-direct.json", direct)
    pair = None
    # ---- range: the whole pull request c_v..c_f
    if link.get("c_v") and link.get("c_v") != link.get("c0") and str(link.get("cv_is_ancestor")) == "1":
        fcb, how = circom.fixed_codebase(bug, link, base="c_v")
        new = circom.compile_entry(bug, fcb, out / "new-range")
        if _ok(new) and not _same(direct["old"], new):
            pair = dict(direct, new=new, reach="range", patch_method=how)
        elif not _ok(new):
            row["note"] = "range build failed: " + new.get("error", "")[:120]
    # ---- entry: a caller of, or a patched copy of, the reached template
    ed = Path(ROOT) / "annotations" / "entries" / bug["slug"]
    es = _entries(ed) if ed.exists() else None
    if pair is None and es is not None:
        cb, fcb = _codebases(bug, link)
        old = circom.compile_entry(bug, cb, out / "old-entry", entry=es[0])
        new = circom.compile_entry(bug, fcb, out / "new-entry", entry=es[1])
        if _ok(old) and _ok(new) and not _same(old, new):
            pair = dict(direct, old=old, new=new, reach="entry", entry_kind=es[2])
        else:
            row["note"] = (row["note"] + " | entry: " + (old.get("error", "") if not _ok(old) else
                           new.get("error", "") if not _ok(new) else "still identical"))[:240]
    if pair is None:
        write_json(out / "pair.json", direct)
        return row
    write_json(out / "pair.json", pair)
    _drop_caches(bug["slug"])
    row["method"] = pair["reach"]
    return row


def _safe(item):
    try:
        return reach_fix(item)
    except Exception as e:  # noqa: BLE001
        return {"id": item[0]["id"], "slug": item[0]["slug"], "direct": "", "method": "",
                "note": "error: %r" % e}


def main(args):
    bugs = selected(load_bugs(), args)
    links = {r["id"]: r for r in read_csv(P("results", "01_links.csv"))}
    fixes = {r["id"] for r in read_csv(P("results", "02_fixes.csv"))}
    bugs = [b for b in bugs if b["id"] in fixes and b["dsl"] == "Circom" and b["id"] in links]
    items = [(b, links[b["id"]], getattr(args, "force", False)) for b in bugs]
    jobs = getattr(args, "jobs", None) or cfg()["run"]["jobs"]
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        rows = list(ex.map(_safe, items))
    for r in rows:
        if r["direct"] == "identical" or r.get("focus"):
            log("  %s: direct %s, %s%s %s" % (r["id"], r["direct"] or "?",
                                            r["method"] or ("unreached" if r["direct"] == "identical" else "-"),
                                            ", " + r["focus"] if r.get("focus") else "", r["note"]))
    f = P("results", "03_reach.csv")
    done = {r["id"] for r in rows}
    keep = [r for r in (read_csv(f) if f.exists() else []) if r["id"] not in done]
    rows = keep + rows
    write_csv(f, rows)
    n = sum(r["direct"] == "identical" for r in rows)
    log("identical direct builds: %d; reached by range=%d, entry=%d; focus pairs=%d" % (
        n, sum(r["method"] == "range" for r in rows), sum(r["method"] == "entry" for r in rows),
        sum(r.get("focus") == "focus" for r in rows)))
