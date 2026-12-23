# ease-zk-bugfix

Code and data for an empirical study of **how bugs in zero-knowledge (ZK) circuits get fixed**
(target: EASE 2027, Research track).

## Questions

- **RQ1** What changes do developers make to fix ZK circuit bugs?
- **RQ2** How large and how localized are these fixes?
- **RQ3** Are the fixes complete, or do they need follow-up fixes?
- **RQ4** Do fixes come with tests that would catch the bug again?

## Data source

The study starts from [zkbugs](https://github.com/zksecurity/zkbugs) (MIT), a dataset of
reproducible ZK vulnerabilities. Each bug has a `zkbugs_config.json` with the project URL,
the vulnerable commit and the fix commit. The snapshot commit is pinned in `config.toml`.

## Layout

```
config.toml        every parameter of the study (tau, theta, eta, B, t, |U|, seeds)
requirements.txt   pinned Python packages
scripts/           setup.sh (local tools), check_env.sh (prints what the machine has)
zkfix/             the pipeline, one module per stage
data/
  zkbugs/          zkbugs snapshot and Circom codebases (downloaded, not committed)
  repos/           bare clones of the project repositories (downloaded, not committed)
  raw/ processed/  reserved for hand-made inputs and cleaned tables
results/           CSV/JSON output of each stage; review sheets in results/coding/;
                   results/final/ is what the paper reports
analysis/          notebooks and figures built from results/
work/ tools/ .venv/   builds, caches, Node.js, circom, Python packages (not committed)
```

The paper itself (LaTeX) is kept outside this repository.

## Setup (Linux or WSL, inside this folder)

```
bash scripts/setup.sh
```

It needs python3 (>= 3.11, with venv), git, curl and tar. Everything else is installed into
this folder: Python packages in `.venv/`, Node.js and circom in `tools/`. If the circom
release binary cannot be used, `bash scripts/setup.sh --build-circom` builds it from source
with a Rust toolchain kept in `tools/rust/` (this route needs a C compiler on the system).

## Stages

```
.venv/bin/python -m zkfix collect        # 01_*: zkbugs snapshot, repo mirrors, fix linking
.venv/bin/python -m zkfix characterise   # 02_*: hunks, size, locality, R1CS delta, clones, follow-ups
.venv/bin/python -m zkfix patterns       # 03_*: rule pre-labels and the coding sheet
.venv/bin/python -m zkfix reach          # 03_reach.csv: rebuild fixes whose builds are identical, focus pairs
.venv/bin/python -m zkfix check          # 04_*: bounded completeness check of Circom fixes
.venv/bin/python -m zkfix replay         # 04_replay.csv: confirmed counterexamples replayed on the fix
.venv/bin/python -m zkfix label          # 04_labels.csv: outcome of Algorithm 3 per fix
.venv/bin/python -m zkfix tests          # 05_*: tests shipped with fixes, optional bug-revealing runs
.venv/bin/python -m zkfix analyze        # 06_*: tables and statistics
.venv/bin/python scripts/finalize_results.py   # results/final/: stage outputs + manual review
```

Options: `--limit N`, `--ids ID ...`, `--dsl Circom Halo2 ...`, `--jobs N`, `--force`
(recompute cached per-bug results). Every stage keeps its per-bug work in `work/`, so a run
can be stopped and restarted.

## Manual steps

- `results/coding/link_review.csv`: verdict on each linked commit (valid, wrong, swapped,
  docs-only, uncertain) with a one-line reason; the paper covers every link that is not wrong.
- `results/coding/coding.csv`: `patterns` (`;`-separated, primary first), `root_cause` and
  `tangled` for each fix, with a note.
- `results/coding/followups_confirmed.csv`: `confirmed` 1 or 0 for each follow-up candidate,
  with a note. `scripts/finalize_results.py` copies these verdicts into `results/final/`.
- `results/coding/br_commands.csv`: for fixes that ship tests, give the project's setup and
  test command to measure bug-revealing tests, then run `tests` again.

## Hand-made inputs (annotations/)

- `annotations/entries/<slug>/`: an entry pair for a fix whose zkbugs entrypoint does not reach
  the patched code (`entry.circom`, a caller compiled against both codebases, or `old.circom` and
  `new.circom`, a copy with the fix applied), and `focus/` with a small wrapper around the patched
  statement and its `input.json` for fixes where no input fits the whole circuit. Each folder has a
  README.md that names the reached template and the commit.
- `annotations/report_attacks.json`: per fix, what the audit report names as the attack (input
  families, concrete inputs to reject, inputs on which the vulnerable version admits a wrong
  output, renamed outputs, and "attack_if": the report's attack condition as a predicate on the
  inputs, used by `check` to triage honest inputs that only the vulnerable version accepts).
- `annotations/links.json`: fix commits set by hand where the zkbugs fix commit is not in the
  project's public history and SearchLog picked a commit that fixes another finding; each entry
  says what ties the commit to the finding. A run of `collect` or `characterise` with `--ids`
  replaces only those rows of its results.

## Other DSLs

Collection, characterisation and pattern coding work for every DSL in zkbugs; the
`[rules.<DSL>]` tables in `config.toml` hold the constraint and witness patterns. The
completeness check is Circom only; another DSL needs a front end that produces an R1CS
like `zkfix/circom.py`.

## License

MIT, see `LICENSE`.
