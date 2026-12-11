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
the vulnerable commit and the fix commit.

## Layout

```
data/
  raw/         # downloaded inputs (zkbugs snapshot, fix diffs); not committed if large
  processed/   # cleaned tables used by the analysis (CSV)
scripts/       # collection: fetch zkbugs, resolve fix commits, extract diffs
analysis/      # coding sheets, metrics, notebooks for RQ1-RQ4
results/       # figures and tables that go into the paper
```

The paper itself (LaTeX) is kept outside this repository.

## License

MIT, see `LICENSE`.
