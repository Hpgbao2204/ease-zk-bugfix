"""Build results/final/ from the stage outputs in results/ and the manual
review sheets in results/coding/.

Two steps are applied on top of the stage outputs:
  1. Follow-up commits take the manual verdict (confirmed 0/1) from
     results/coding/followups_confirmed.csv.
  2. Where the patch does not apply to the zkbugs codebase and whole files
     are copied over (patch_method "overlay"), the R1CS delta also contains
     changes from other commits; dC falls back to the source proxy dC_src
     (dC_method "source-overlay"), as for fixes that do not compile.

  python scripts/finalize_results.py
"""
import csv
import shutil
from pathlib import Path

R = Path(__file__).resolve().parent.parent / "results"
OUT = R / "final"


def read(p):
    with open(p, newline="") as f:
        return list(csv.DictReader(f))


def write(p, rows):
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    OUT.mkdir(exist_ok=True)
    for n in ("01_links.csv", "02_clones.csv", "03_reach.csv", "04_completeness.csv",
              "04_replay.csv", "04_labels.csv"):
        shutil.copy(R / n, OUT / n)
    if (OUT / "coding").exists():
        shutil.rmtree(OUT / "coding")
    shutil.copytree(R / "coding", OUT / "coding")

    conf = {(r["id"], r["commit"]): r["confirmed"] for r in read(R / "coding" / "followups_confirmed.csv")}
    fu = read(R / "02_followups.csv")
    missing = 0
    for r in fu:
        k = (r["id"], r["commit"])
        if k in conf:
            r["confirmed"] = conf[k]
        else:
            missing += 1
    write(OUT / "02_followups.csv", fu)

    fixes = read(R / "02_fixes.csv")
    moved = 0
    for r in fixes:
        if r["patch_method"] == "overlay" and r["dC_method"] == "r1cs" and r["dC"] not in ("", "0"):
            r["dC"], r["dC_method"] = r["dC_src"], "source-overlay"
            moved += 1
    write(OUT / "02_fixes.csv", fixes)
    print(f"final results in {OUT}: {sum(r['confirmed'] == '1' for r in fu)} confirmed follow-ups "
          f"({missing} without a verdict), {moved} overlay fixes on the source proxy")


if __name__ == "__main__":
    main()
