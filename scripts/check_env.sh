#!/usr/bin/env bash
# Prints what this machine has; changes nothing.
CODE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "== machine"; nproc; free -g | head -2; df -h "$CODE" | tail -1
grep -m1 "model name" /proc/cpuinfo; . /etc/os-release && echo "$PRETTY_NAME"; uname -r
echo "== tools"
for t in python3 git curl tar sha256sum cc; do printf "%-10s " "$t"; command -v "$t" >/dev/null && echo ok || echo MISSING; done
python3 --version; python3 -c "import venv, ensurepip; print('venv ok')" 2>&1
echo "== local tools in Code/"
[[ -x "$CODE/.venv/bin/python" ]] && "$CODE/.venv/bin/python" -c "import cvc5, numpy, scipy, lifelines; print('python packages ok')" 2>&1 || echo ".venv missing"
[[ -x "$CODE/tools/node/bin/node" ]] && "$CODE/tools/node/bin/node" --version || echo "node missing"
[[ -x "$CODE/tools/bin/circom" ]] && "$CODE/tools/bin/circom" --version || echo "circom missing"
