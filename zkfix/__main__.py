"""Command line: python -m zkfix <stage> [options]

Stages, in order:
  collect       Stage 1: zkbugs snapshot, repo mirrors, fix linking
  characterise  Stage 2: hunks, sides, size, locality, R1CS delta, clones, follow-ups
  patterns      Stage 3: rule pre-labels and coding sheets
  kappa         Stage 3: Cohen's kappa once both coders filled the calibration rows
  check         Stage 4: bounded differential completeness check (Circom)
  tests         Stage 4: tests shipped with fixes (and bug-revealing runs if configured)
  analyze       Tables and statistics for the paper
  all           collect, characterise, patterns, check, tests, analyze
"""
import argparse
import multiprocessing
import os
import sys
import time

from .common import log, tool_env


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zkfix", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["collect", "characterise", "patterns", "kappa", "check",
                                      "tests", "analyze", "all"])
    ap.add_argument("--limit", type=int, default=None, help="only the first N selected bugs")
    ap.add_argument("--ids", nargs="*", default=None, help="only these zkbugs Ids")
    ap.add_argument("--dsl", nargs="*", default=None, help="override [select].dsls")
    ap.add_argument("--jobs", type=int, default=None, help="parallel workers")
    ap.add_argument("--force", action="store_true", help="recompute cached per-bug results")
    args = ap.parse_args(argv)
    os.environ.update(tool_env())     # keep temp, cache and config files inside the work folder
    # forkserver needs a Unix socket in TMPDIR, which a Windows drive under WSL cannot hold
    if sys.platform.startswith("linux"):
        multiprocessing.set_start_method("fork", force=True)

    stages = ["collect", "characterise", "patterns", "check", "tests", "analyze"] \
        if args.stage == "all" else [args.stage]
    for st in stages:
        t0 = time.time()
        log(f"=== {st} ===")
        mod = __import__(f"zkfix.{ {'kappa': 'patterns'}.get(st, st) }", fromlist=["x"])
        (mod.kappa_main if st == "kappa" else mod.main)(args)
        log(f"=== {st} done in {time.time() - t0:.0f}s ===")


if __name__ == "__main__":
    sys.exit(main())
