"""Circom support: prepare the vulnerable and the fixed codebase, compile the
bug's direct entrypoint to R1CS, parse .r1cs/.sym/.wtns, normalise
constraints (nf) and compute Delta_C (Eq. dc)."""
import os
import random
import re
import shutil
import struct
from collections import Counter
from pathlib import Path

from .common import P, cfg, git, log, read_json, run, write_json
from .collect import mirror_path, zkbugs_dir

BN254 = 21888242871839275222246405745257275088548364400416055508181593621284548575617


# ------------------------------------------------------------------ codebases
def _nogit_env_run(cmd, cwd):
    """Run git apply outside any repository (the zkbugs checkout encloses
    the codebases, so stop git from discovering it)."""
    import subprocess
    from .common import tool_env
    env = tool_env()
    env["GIT_CEILING_DIRECTORIES"] = str(Path(cwd).parent)
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def ensure_codebases(bugs):
    """Materialise dataset/codebases/... for the given bugs from the local
    mirrors (git archive at c_v), apply zkbugs patches, then run the
    dependency set-up of zkbugs' download_sources.sh in relink-only mode."""
    root = zkbugs_dir()
    made = 0
    for b in bugs:
        if not b.get("codebase") or not b.get("c_v"):
            continue
        cb = root / b["codebase"]
        # zkbugs' dependency step may create folders inside a codebase before
        # it exists, so a stamp (not a non-empty folder) marks an extracted one.
        if (cb / ".zkfix_extracted").exists():
            continue
        m = mirror_path(b["repo"])
        if not m.exists() or git(m, "cat-file", "-e", b["c_v"] + "^{commit}", check=False).returncode:
            log(f"  no codebase for {b['id']}: commit {b['c_v'][:10]} missing")
            continue
        cb.mkdir(parents=True, exist_ok=True)
        tar = P("work", "tmp", f"cb-{b['slug']}.tar")
        git(m, "archive", "--format=tar", "-o", str(tar), b["c_v"])
        run(["tar", "-xf", str(tar), "-C", str(cb)])
        tar.unlink()
        org, proj = b["repo"].split("/")
        patch = root / "scripts" / "patches" / f"{org}_{proj}_{b['c_v'][:10]}.patch"
        if patch.exists() and patch.stat().st_size:
            r = _nogit_env_run(["git", "apply", str(patch)], cb)
            if r.returncode:
                log(f"  zkbugs patch failed for {b['codebase']}")
        (cb / ".zkfix_extracted").write_text(b["c_v"])
        made += 1
    tmp = P("work", "tmp", "zkbugs-deps")
    stamp = tmp / ".relinked"
    if made or not stamp.exists():
        script = (root / "scripts" / "download_sources.sh").read_text()
        tmp.mkdir(parents=True, exist_ok=True)
        # Same script with its temporary folders moved into work/tmp (quoted,
        # since the path may contain spaces); it has to sit next to the
        # original so that it finds the dataset root.
        script = re.sub(r"/tmp/([A-Za-z0-9._-]+)", lambda m: '"%s/%s"' % (tmp, m.group(1)), script)
        local = root / "scripts" / "zkfix_relink_local.sh"
        local.write_text(script)
        local.chmod(0o755)
        r = run(["bash", str(local), "--force-relink"], cwd=root, check=False, timeout=3600)
        problems = [ln for ln in (r.stdout + r.stderr).splitlines()
                    if "too many arguments" in ln or "No such file" in ln or "ERR!" in ln]
        if r.returncode or problems:
            log("  dependency set-up: rc=%d %s" % (r.returncode, " | ".join(problems[:5])))
        stamp.write_text(str(r.returncode))
    return made


def fixed_codebase(bug, link, base="c0"):
    """Sibling copy of the vulnerable codebase with the fix applied to the
    Circom sources. base="c0" applies the diff of the fixing commit itself;
    base="c_v" applies the whole range c_v..c_f (all commits of the fixing
    pull request), used when the fixing commit alone leaves the reached
    circuit unchanged. Returns (path, method)."""
    root = zkbugs_dir()
    cb = root / bug["codebase"]
    sfx = "" if base == "c0" else "_range"
    dst = cb.parent / f"{cb.name}__fixed{sfx}_{bug['slug']}"
    stamp = dst / ".zkfix_method"
    relinked = P("work", "tmp", "zkbugs-deps", ".relinked")
    if stamp.exists() and (not relinked.exists() or stamp.stat().st_mtime >= relinked.stat().st_mtime):
        st = stamp.read_text().split()
        # the stamp records the fix commit it was built for; a copy built for another
        # commit (the link changed) is rebuilt. Stamps from before this field are kept
        # unless the link was set by hand (annotations/links.json).
        made_for = st[1] if len(st) > 1 else None
        if made_for == link["c_f"] or (made_for is None and link.get("link_method") != "manual"):
            return dst, st[0] if st else ""
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(cb, dst, symlinks=True)
    m = mirror_path(bug["repo"])
    diff = git(m, "diff", "--no-color", "--no-ext-diff", "--binary", link[base], link["c_f"],
               "--", "*.circom").stdout
    method = "none"
    if diff.strip():
        pf = P("work", "tmp", f"fix-{bug['slug']}.patch")
        pf.write_text(diff)
        r = _nogit_env_run(["git", "apply", "-C1", "--whitespace=nowarn", str(pf)], dst)
        if r.returncode == 0:
            method = "patch"
        else:
            # Overlay: take every changed .circom file as it is at c_f.
            names = git(m, "diff", "--name-status", "--no-renames", link[base], link["c_f"],
                        "--", "*.circom").stdout.splitlines()
            for line in names:
                st, path = line.split("\t", 1)
                target = dst / path
                if st == "D":
                    if target.exists():
                        target.unlink()
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                blob = git(m, "show", f"{link['c_f']}:{path}", text=False).stdout
                target.write_bytes(blob)
            method = "overlay"
        pf.unlink()
    stamp.write_text(f"{method} {link['c_f']}")
    return dst, method


# ------------------------------------------------------------------ compile
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def link_flags(bugdir, codebase):
    """Include paths as zkbugs_vars.sh defines them, with CODEBASE_PATH
    pointed at the given (vulnerable or fixed) codebase."""
    txt = (Path(bugdir) / "zkbugs_vars.sh").read_text()
    lib = re.search(r"^CIRCOMLIB_PATH=.*$", txt, re.M)
    flags = re.search(r"^CIRCOM_LINK_FLAGS=.*$", txt, re.M)
    script = "\n".join([
        f'ROOT_PATH="{zkbugs_dir()}"', f'BUG_DIR="{bugdir}"', f'CODEBASE_PATH="{codebase}"',
        lib.group(0) if lib else 'CIRCOMLIB_PATH="$ROOT_PATH/dataset/circom/dependencies/circomlib"',
        flags.group(0) if flags else 'CIRCOM_LINK_FLAGS=(-l "$CODEBASE_PATH" -l "$CIRCOMLIB_PATH")',
        'printf "%s\\0" "${CIRCOM_LINK_FLAGS[@]}"'])
    out = run(["bash", "-c", script]).stdout
    return [x for x in out.split("\0") if x]
def _include_shim(lib):
    """Folder S with S/node_modules/circomlib -> the dataset's circomlib, so
    that includes written as "../node_modules/circomlib/..." or
    "node_modules/circomlib/..." resolve through -l S and -l S/a."""
    s = P("work", "includes")
    (s / "a").mkdir(parents=True, exist_ok=True)
    (s / "node_modules").mkdir(parents=True, exist_ok=True)
    link = s / "node_modules" / "circomlib"
    if lib and Path(lib).exists() and not link.exists():
        link.symlink_to(Path(lib).resolve())
    return ["-l", str(s), "-l", str(s / "a")]


def _circoms():
    """circom binaries to try: the default first, then older releases found
    in tools/bin (circom-2.1.9, circom-2.0.9, ...), newest first."""
    from .common import ROOT
    extra = sorted(Path(ROOT, cfg()["paths"]["tools"], "bin").glob("circom-2.*"), reverse=True)
    return ["circom"] + [str(x) for x in extra]


def compile_entry(bug, codebase, outdir, entry=None):
    """Compile the bug's direct entrypoint (zkbugs circuit.circom) against a
    codebase. On a missing include it retries with an include shim, and on a
    syntax/version error with older circom releases. Returns dict with paths
    or an error; "compiler" and "fallback" record what worked."""
    ccfg = cfg()["characterise"]
    bugdir = zkbugs_dir() / bug["path"]
    entry = Path(entry) if entry else bugdir / (bug.get("direct_entrypoint") or "circuit.circom")
    if not entry.exists():
        return {"ok": False, "error": "no direct entrypoint"}
    outdir = Path(outdir)
    name = entry.stem
    r1cs = outdir / f"{name}.r1cs"
    done = {"ok": True, "r1cs": str(r1cs), "sym": str(outdir / f"{name}.sym"),
            "js": str(outdir / f"{name}_js"), "name": name}
    if r1cs.exists() and (outdir / "ok").exists():
        done.update(read_json(outdir / "ok.json") or {})
        return done
    flags = link_flags(bugdir, codebase)
    libs = [flags[i + 1] for i, f in enumerate(flags[:-1]) if f == "-l" and "circomlib" in flags[i + 1]]
    attempts = [("circom", flags, "")]
    if ccfg.get("include_shim", True):
        attempts.append(("circom", flags + _include_shim(libs[0] if libs else ""), "include-shim"))
    if ccfg.get("older_circom", True):
        for c in _circoms()[1:]:
            attempts.append((c, flags + _include_shim(libs[0] if libs else ""), Path(c).name))
    first_err = ""
    for binary, fl, how in attempts:
        if outdir.exists():
            shutil.rmtree(outdir)
        outdir.mkdir(parents=True)
        cmd = [binary, str(entry), "--O0", "--r1cs", "--sym", "--wasm", "-o", str(outdir), *fl]
        r = run(cmd, cwd=bugdir, check=False, timeout=ccfg["compile_timeout_s"], mem_gb=ccfg["compile_mem_gb"])
        if r.returncode == 0 and r1cs.exists():
            meta = {"compiler": Path(binary).name, "fallback": how,
                    "libs": [fl[i + 1] for i, f in enumerate(fl[:-1]) if f == "-l"], "entry": str(entry)}
            write_json(outdir / "ok.json", meta)
            (outdir / "ok").write_text("ok")
            done.update(meta)
            return done
        err = [l.strip() for l in ANSI.sub("", r.stderr + r.stdout).splitlines()
               if l.strip() and "previous errors" not in l and not set(l.strip()) <= set("-│ ╭╰─^")]
        msg = ("timeout" if r.returncode == 124 else " | ".join(err[-3:]))[:400]
        first_err = first_err or msg
        if r.returncode == 124:
            break
        # only retry for errors a shim or an older compiler can fix
        if not re.search(r"P1014|not been found|syntax|semicolon|pragma|version|Invalid|P1000|P1001", msg, re.I):
            break
    return {"ok": False, "error": first_err}


# 3: the fixed side is recompiled from scratch (version 2 could reuse a stale R1CS)
PAIR_VERSION = 3


def build_pair(bug, link, force=False):
    """Compile vulnerable and fixed versions; cached in work/build/<slug>."""
    out = P("work", "build", bug["slug"])
    cache = out / "pair.json"
    if not force:
        c = read_json(cache)
        # a build made for another fix commit (the link changed) is stale; for a
        # hand-set link the build must also come from a fixed copy stamped with it
        if c and c.get("c_f", "" if link.get("link_method") == "manual" else link.get("c_f")) == link.get("c_f") \
                and (link.get("link_method") != "manual" or c.get("pair_version") == PAIR_VERSION):
            return c
    # compile_entry reuses a finished build in its output folder, so a rebuild
    # must clear the fixed side: it may hold the R1CS of an earlier fix commit
    shutil.rmtree(out / "new", ignore_errors=True)
    res = {"old": None, "new": None, "patch_method": "", "c_f": link.get("c_f", ""), "pair_version": PAIR_VERSION}
    cb = zkbugs_dir() / bug["codebase"] if bug.get("codebase") else None
    if not cb or not cb.exists():
        res["error"] = "codebase missing"
        write_json(cache, res)
        return res
    res["old"] = compile_entry(bug, cb, out / "old")
    fcb, method = fixed_codebase(bug, link)
    res["patch_method"] = method
    res["new"] = compile_entry(bug, fcb, out / "new")
    write_json(cache, res)
    return res


# ------------------------------------------------------------------ R1CS
def read_r1cs(path):
    """Parse an iden3 .r1cs file (version 1)."""
    data = Path(path).read_bytes()
    assert data[:4] == b"r1cs", "not an r1cs file"
    pos, nsec = 12, struct.unpack_from("<I", data, 8)[0]
    sections = {}
    for _ in range(nsec):
        stype, ssize = struct.unpack_from("<IQ", data, pos)
        pos += 12
        sections.setdefault(stype, (pos, ssize))
        pos += ssize
    hp, _ = sections[1]
    fsize = struct.unpack_from("<I", data, hp)[0]
    prime = int.from_bytes(data[hp + 4:hp + 4 + fsize], "little")
    o = hp + 4 + fsize
    n_wires, n_out, n_pub, n_prv = struct.unpack_from("<IIII", data, o)
    n_labels = struct.unpack_from("<Q", data, o + 16)[0]
    n_cons = struct.unpack_from("<I", data, o + 24)[0]
    cp, _ = sections[2]
    cons = []

    def lc(p):
        n = struct.unpack_from("<I", data, p)[0]
        p += 4
        terms = {}
        for _ in range(n):
            w = struct.unpack_from("<I", data, p)[0]
            v = int.from_bytes(data[p + 4:p + 4 + fsize], "little")
            terms[w] = v
            p += 4 + fsize
        return terms, p

    p = cp
    for _ in range(n_cons):
        a, p = lc(p)
        b, p = lc(p)
        c, p = lc(p)
        cons.append((a, b, c))
    return {"prime": prime, "n_wires": n_wires, "n_out": n_out, "n_pub": n_pub, "n_prv": n_prv,
            "n_labels": n_labels, "constraints": cons}


def read_sym(path):
    """wire index -> first signal name (main.* names)."""
    names = {}
    for line in Path(path).read_text().splitlines():
        parts = line.split(",", 3)
        if len(parts) < 4:
            continue
        wire = int(parts[1])
        if wire >= 0 and wire not in names:
            names[wire] = parts[3]
    return names


def read_sym_full(path):
    """wire index -> list of all signal names, and the number of components."""
    names, comps = {}, set()
    for line in Path(path).read_text().splitlines():
        parts = line.split(",", 3)
        if len(parts) < 4:
            continue
        wire = int(parts[1])
        comps.add(parts[2])
        if wire >= 0:
            names.setdefault(wire, []).append(parts[3])
    return names, len(comps)


def read_wtns(path):
    data = Path(path).read_bytes()
    assert data[:4] == b"wtns"
    pos, nsec = 12, struct.unpack_from("<I", data, 8)[0]
    sec = {}
    for _ in range(nsec):
        st, sz = struct.unpack_from("<IQ", data, pos)
        pos += 12
        sec[st] = (pos, sz)
        pos += sz
    hp, _ = sec[1]
    fsize = struct.unpack_from("<I", data, hp)[0]
    n = struct.unpack_from("<I", data, hp + 4 + fsize)[0]
    wp, _ = sec[2]
    return [int.from_bytes(data[wp + i * fsize: wp + (i + 1) * fsize], "little") for i in range(n)]


def satisfied(r1cs, w):
    p = r1cs["prime"]
    bad = 0
    for a, b, c in r1cs["constraints"]:
        ev = lambda t: sum(v * w[k] for k, v in t.items()) % p
        if (ev(a) * ev(b) - ev(c)) % p:
            bad += 1
    return bad


# ------------------------------------------------------------------ normal form
def _canon_name(n):
    return re.sub(r"^main\.", "", n)


def normal_form(r1cs, names):
    """nf: wires named by signal path, linear combinations as sorted term
    tuples scaled so that the first coefficient is 1, A/B unordered, and the
    whole constraint scaled consistently. Returns a Counter (multiset)."""
    p = r1cs["prime"]

    def nm(w):
        return "1" if w == 0 else _canon_name(names.get(w, f"_w{w}"))

    def norm_lc(t):
        items = sorted((nm(w), v % p) for w, v in t.items() if v % p)
        if not items:
            return (), 1
        inv = pow(items[0][1], p - 2, p)
        return tuple((n, v * inv % p) for n, v in items), items[0][1]

    out = Counter()
    for a, b, c in r1cs["constraints"]:
        na, ka = norm_lc(a)
        nb, kb = norm_lc(b)
        nc, kc = norm_lc(c)
        # A*B = C  <=>  na*nb = C/(ka*kb); keep C scaled relative to ka*kb.
        if na and nb:
            scale = pow(ka * kb % p, p - 2, p)
            cc = tuple((n, v * kc * scale % p) for n, v in nc)
            ab = tuple(sorted([na, nb]))
            out[("q", ab, cc)] += 1
        else:
            out[("l", nc)] += 1
    return out


def delta_c(old, new):
    """Eq. dc on compiled constraints, plus sizes."""
    r_old, r_new = read_r1cs(old["r1cs"]), read_r1cs(new["r1cs"])
    n_old = normal_form(r_old, read_sym(old["sym"]))
    n_new = normal_form(r_new, read_sym(new["sym"]))
    added = sum((n_new - n_old).values())
    removed = sum((n_old - n_new).values())
    return {"dC": added + removed, "dC_added": added, "dC_removed": removed,
            "n_constraints_old": len(r_old["constraints"]), "n_constraints_new": len(r_new["constraints"]),
            "n_wires_new": r_new["n_wires"], "n_out": r_new["n_out"],
            "n_inputs": r_new["n_pub"] + r_new["n_prv"]}


# ------------------------------------------------------------------ witnesses
def input_layout(r1cs, names):
    """Input wires of main in R1CS order with their signal names."""
    first = 1 + r1cs["n_out"]
    return [(w, _canon_name(names.get(w, f"_w{w}"))) for w in range(first, first + r1cs["n_pub"] + r1cs["n_prv"])]


def inputs_json(assign):
    """{'a[0][1]': v, 'b': v} -> nested JSON object accepted by circom."""
    obj = {}
    for name, val in assign.items():
        m = re.match(r"^([^\[]+)((?:\[\d+\])*)$", name)
        if not m:
            continue
        key, idx = m.group(1), [int(x) for x in re.findall(r"\[(\d+)\]", m.group(2))]
        if "." in key:      # inputs of sub-components never belong to main's input
            continue
        if not idx:
            obj[key] = str(val)
            continue
        cur = obj.setdefault(key, [])
        for i, k in enumerate(idx):
            while len(cur) <= k:
                cur.append([] if i < len(idx) - 1 else "0")
            if i == len(idx) - 1:
                cur[k] = str(val)
            else:
                cur = cur[k]
    return obj


def flatten_inputs(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten_inputs(v, k if not prefix else f"{prefix}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.update(flatten_inputs(v, f"{prefix}[{i}]"))
    else:
        out[prefix] = int(obj, 0) if isinstance(obj, str) else int(obj)
    return out


def gen_witness(build, inp, workdir):
    """Run circom's wasm witness generator. Returns (witness | None, error)."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    js = Path(build["js"])
    import json
    fin, fout = workdir / "input.json", workdir / "witness.wtns"
    fin.write_text(json.dumps(inp))
    if fout.exists():
        fout.unlink()
    r = run(["node", str(js / "generate_witness.js"), str(js / f"{build['name']}.wasm"), str(fin), str(fout)],
            check=False, timeout=cfg()["check"]["witness_timeout_s"])
    if r.returncode != 0 or not fout.exists():
        msg = (r.stderr + r.stdout).strip().splitlines()
        return None, (msg[0] if msg else f"rc={r.returncode}")[:200]
    return read_wtns(fout), ""


def honest_inputs(bug, layout, n, bits, seed):
    """U: the dataset's own input (if any) plus n random inputs of the same
    shape; each value is drawn with at most the bit length of the example
    value (0/1 stay bits), capped at B bits."""
    import json
    bugdir = zkbugs_dir() / bug["path"]
    base = {}
    f = bugdir / "direct_input.json"
    if f.exists():
        try:
            base = flatten_inputs(json.loads(f.read_text()))
        except Exception:
            base = {}
    rnd = random.Random(f"{seed}:{bug['id']}")
    names = [n_ for _, n_ in layout]
    U = []
    if base and set(base) >= set(names):
        U.append(("dataset", {k: base[k] for k in names}))
    # width of a signal family (all elements of one input array): a zero in
    # the example (e.g. padding bytes) takes the width of its siblings
    import re
    fam = lambda k: re.sub(r"\[\d+\]", "[]", k)
    fw = {}
    for k, v in base.items():
        fw[fam(k)] = max(fw.get(fam(k), 0), v.bit_length())
    for i in range(n):
        a = {}
        for nm in names:
            ex = base.get(nm)
            w = max((ex or 0).bit_length(), fw.get(fam(nm), 0))
            if ex is not None and w <= 1:
                a[nm] = rnd.randint(0, 1)
            else:
                width = min(bits, max(1, w)) if ex is not None else bits
                a[nm] = rnd.randrange(0, 1 << width)
        U.append((f"rand{i}", a))
    return U
