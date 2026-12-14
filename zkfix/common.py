"""Shared helpers: configuration, paths, subprocess calls, CSV/JSON I/O."""
import csv
import json
import os
import re
import resource
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_CFG = None


def cfg():
    global _CFG
    if _CFG is None:
        with open(ROOT / "config.toml", "rb") as fh:
            _CFG = tomllib.load(fh)
    return _CFG


def P(key, *parts):
    """Path under one of the configured folders, created on demand."""
    base = ROOT / cfg()["paths"][key]
    base.mkdir(parents=True, exist_ok=True)
    return base.joinpath(*parts)


def tool_env():
    """Environment for child processes: local tools first, all temp/cache
    files inside the work folder."""
    env = dict(os.environ)
    tools = P("tools")
    extra = [str(tools / "bin"), str(tools / "node" / "bin")]
    venv_bin = ROOT / ".venv" / "bin"
    if venv_bin.exists():
        extra.insert(0, str(venv_bin))
    env["PATH"] = os.pathsep.join(extra + [env.get("PATH", "")])
    tmp = P("work", "tmp")
    tmp.mkdir(parents=True, exist_ok=True)
    env["TMPDIR"] = str(tmp)
    env["npm_config_cache"] = str(P("work", "npm-cache"))
    env["GIT_TERMINAL_PROMPT"] = "0"
    for k, sub in (("XDG_CACHE_HOME", "cache"), ("XDG_CONFIG_HOME", "config"), ("MPLCONFIGDIR", "mpl")):
        env[k] = str(P("work", sub))
    return env


def _limits(mem_gb):
    def setter():
        if mem_gb:
            lim = int(mem_gb * (1 << 30))
            resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
        os.setsid()
    return setter


def run(cmd, cwd=None, timeout=None, check=True, mem_gb=None, text=True, input=None):
    """Run a command; returns CompletedProcess. On timeout returns rc=124."""
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=tool_env(), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, stdin=subprocess.PIPE if input is not None else None,
                                text=text, preexec_fn=_limits(mem_gb))
        try:
            out, err = proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
            out, err = proc.communicate()
            res = subprocess.CompletedProcess(cmd, 124, out, (err or "") + "\nTIMEOUT")
            if check:
                raise RuntimeError(f"timeout: {' '.join(map(str, cmd))}")
            return res
    except FileNotFoundError as exc:
        if check:
            raise
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    res = subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n{(err or '')[-2000:]}")
    return res


def git(repo, *args, check=True, timeout=None, text=True):
    return run(["git", "-C", str(repo), *args], check=check, timeout=timeout, text=text)


def log(msg):
    sys.stderr.write(time.strftime("[%H:%M:%S] ") + msg + "\n")
    sys.stderr.flush()


def write_csv(path, rows, fields=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = list(rows)
    if fields is None:
        fields = []
        for r in rows:
            for k in r:
                if k not in fields:
                    fields.append(k)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: _cell(r.get(k)) for k in fields})
    return path


def _cell(v):
    if isinstance(v, (list, tuple, set)):
        return ";".join(map(str, v))
    if isinstance(v, bool):
        return int(v)
    return "" if v is None else v


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".part")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, default=str)
    tmp.replace(path)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def slug(bug_id):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", bug_id)


def rules_for(dsl):
    rules = cfg()["rules"]
    return rules.get(dsl, rules["default"])


def selected(bugs, args=None):
    """Apply [select] and command-line filters."""
    sel = cfg()["select"]
    dsls = getattr(args, "dsl", None) or sel["dsls"]
    ids = getattr(args, "ids", None) or sel["ids"]
    limit = getattr(args, "limit", None)
    if limit is None:
        limit = sel["limit"]
    out = [b for b in bugs if b["dsl"] in dsls]
    if ids:
        out = [b for b in out if b["id"] in ids or b["slug"] in ids]
    out.sort(key=lambda b: b["id"])
    return out[:limit] if limit else out


def jobs(args=None):
    return getattr(args, "jobs", None) or cfg()["run"]["jobs"]
