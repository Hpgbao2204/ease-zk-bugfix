# ease-zk-bugfix

Replication package for an empirical study of how developers fix bugs in zero-knowledge (ZK)
circuits. The pipeline links each bug of the [zkbugs](https://github.com/zksecurity/zkbugs)
dataset to its fixing commit, characterises the fix (size, locality, R1CS delta, follow-up
fixes, tests), and, for Circom, checks the fix with a bounded differential completeness check
and a counterexample replay.

## Contents

| Path | Content |
|---|---|
| `zkfix/` | the pipeline, one module per stage |
| `config.toml` | every parameter of the study, including the pinned zkbugs commit |
| `annotations/` | hand-made inputs: fix links set by hand, entry wrappers, report attacks |
| `results/coding/` | manual review sheets (links, fix patterns, follow-up fixes) |
| `results/final/` | the data reported in the paper (40 fixes) |
| `results/` | raw output of the last full run, one CSV per stage |
| `scripts/` | `setup.sh` (local tools), `check_env.sh`, `finalize_results.py` |

## Data

The inputs are not committed because they are public and take several gigabytes.
`collect` downloads the zkbugs snapshot at the commit pinned in `config.toml`
(`212cc50`, 2026-09-30) and clones each project repository into `data/repos/`.

## Requirements

Linux or WSL 2, Python ≥ 3.11 with `venv`, git, curl and tar. `scripts/setup.sh` installs the
rest into this folder: Python packages from `requirements.txt` into `.venv/`, Node.js and
circom into `tools/` (`--build-circom` builds circom from source instead).

```
bash scripts/setup.sh
bash scripts/check_env.sh      # prints what the machine has
```

## Reproduction

The numbers in the paper can be read directly from `results/final/`. To rerun the study:

```
.venv/bin/python -m zkfix all --jobs 2
.venv/bin/python scripts/finalize_results.py
```

`all` runs the stages below in order; each stage can also be run alone.

| Stage | Output | Step |
|---|---|---|
| `collect` | `01_*` | zkbugs snapshot, repository mirrors, fix linking |
| `characterise` | `02_*` | hunks, size, locality, R1CS delta, clones, follow-ups |
| `patterns` | `03_prelabels.csv` | rule-based pattern pre-labels, coding sheet |
| `reach` | `03_reach.csv` | builds that reach the patched code |
| `check` | `04_completeness.csv` | bounded differential completeness check |
| `context` | `04_context.csv` | context of non-deterministic components |
| `replay` | `04_replay.csv` | confirmed counterexamples replayed on the fix |
| `label` | `04_labels.csv` | final label per fix |
| `export` | `04_queries.csv` | every solver query, for plots |
| `tests` | `05_tests.csv` | tests shipped with the fix |
| `analyze` | `06_*` | tables and statistics |

Options: `--ids ID ...`, `--limit N`, `--dsl ...`, `--jobs N`, `--force`. Per-fix work is
cached in `work/`, so a stopped run resumes where it left off. On an AMD Ryzen 7 7840HS with
32 GB RAM, `check` and `replay` take 22.8 hours in total; the largest circuits need up to
about 24 GB of RAM, so we suggest `--jobs 1` or `--jobs 2`.

## Manual inputs

`finalize_results.py` merges the stage outputs with three review sheets in `results/coding/`:
`link_review.csv` (verdict on each fix link), `coding.csv` (fix patterns, root cause, tangled
changes) and `followups_confirmed.csv` (verdict on each follow-up candidate). Each row
carries a one-line rationale.

## License

MIT, see `LICENSE`. The zkbugs dataset is distributed under its own MIT license.
