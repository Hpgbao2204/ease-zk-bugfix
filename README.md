# ease-zk-bugfix

Code and data for an empirical study of **how bugs in zero-knowledge (ZK) circuits get fixed**
(target: EASE 2027, Research track).

## Research questions (draft)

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
config.toml        every parameter of the study (tau, theta, eta, calibration share, B, t, |U|, seeds)
requirements.txt   pinned Python packages
scripts/           setup.sh (local tools), check_env.sh (prints what the machine has)
zkfix/             the pipeline, one module per stage
data/
  zkbugs/          zkbugs snapshot and Circom codebases (downloaded, not committed)
  repos/           bare clones of the project repositories (downloaded, not committed)
  raw/ processed/  reserved for hand-made inputs and cleaned tables
results/           CSV/JSON output of each stage; coding sheets in results/coding/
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
.venv/bin/python -m zkfix patterns       # 03_*: rule pre-labels, coding sheets for two coders
.venv/bin/python -m zkfix kappa          # 03_kappa.csv once both coders filled the calibration rows
.venv/bin/python -m zkfix check          # 04_*: bounded completeness check of Circom fixes
.venv/bin/python -m zkfix tests          # 05_*: tests shipped with fixes, optional bug-revealing runs
.venv/bin/python -m zkfix analyze        # 06_*: tables and statistics
```

Options: `--limit N`, `--ids ID ...`, `--dsl Circom Halo2 ...`, `--jobs N`, `--force`
(recompute cached per-bug results). Every stage keeps its per-bug work in `work/`, so a run
can be stopped and restarted.

## Completeness check (stage 4)

The determinism query is asked of the whole circuit and of component instances.
`zkfix/modular.py` splits the R1CS by signal path (from the `.sym` file), takes each
instance's inputs and outputs from the `signal input`/`signal output` declarations of its
template, and turns an instance into a virtual circuit. The check starts at the lowest common
ancestor of the changed instances and goes up to `main`; the verdict comes from the largest
scope it decides (`scope` = `circuit` or `component` in `04_completeness.csv`).

- Propagation of input-determined wires runs on every circuit, whatever its size; a proof by
  propagation holds for all inputs (`bits_new = field`). The SMT solver is called up to
  `smt_max_constraints`.
- A query decided by the solver is repeated for the widths in `bits_sweep`; `bits_old` and
  `bits_new` hold the widest decided width.
- With `sweep = true`, every distinct component shape of both versions is checked once
  (`sw_old_*`, `sw_new_*`: instances, shapes, instances proven deterministic, counterexamples,
  constraints covered).
- Compilation retries a missing `node_modules/circomlib` include through a shim folder and a
  syntax or version error with the older releases in `tools/bin/circom-2.*`.

## Manual steps

- `results/02_followups.csv`: set `confirmed` to 1 or 0 for each follow-up candidate.
- `results/coding/coder_A.csv`, `coder_B.csv`: fill `patterns` (`;`-separated), `root_cause`
  and `tangled`, then run `kappa`.
- `results/coding/br_commands.csv`: for fixes that ship tests, give the project's setup and
  test command to measure bug-revealing tests, then run `tests` again.

## Other DSLs

Collection, characterisation and pattern coding work for every DSL in zkbugs; the
`[rules.<DSL>]` tables in `config.toml` hold the constraint and witness patterns. The
completeness check is Circom only; another DSL needs a front end that produces an R1CS
like `zkfix/circom.py`.

## License

MIT, see `LICENSE`.
