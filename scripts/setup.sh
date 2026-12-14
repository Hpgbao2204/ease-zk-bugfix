#!/usr/bin/env bash
# One-time setup. Everything goes inside this Code folder:
#   .venv/        Python packages (cvc5 with finite fields, numpy, scipy, lifelines)
#   tools/node/   Node.js (runs circom's witness generators)
#   tools/bin/    circom
#   tools/rust/   Rust toolchain, only with --build-circom
#   work/         pip cache and temporary files
# Nothing is installed system-wide and nothing is written outside this folder.
#
# Usage:  bash scripts/setup.sh                 (circom release binary)
#         bash scripts/setup.sh --build-circom  (build circom from source instead)
set -euo pipefail

CODE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_VER="v24.24.0"
NODE_SHA="dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937"
CIRCOM_VER="v2.2.3"
BUILD_CIRCOM=0
[[ "${1:-}" == "--build-circom" ]] && BUILD_CIRCOM=1

mkdir -p "$CODE/tools/bin" "$CODE/work/tmp" "$CODE/work/pip-cache"
export TMPDIR="$CODE/work/tmp"
cd "$CODE"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1 ($2)"; exit 1; }; }
need python3 "apt package python3"
need git "apt package git"
need curl "apt package curl"
need tar "apt package tar"
need sha256sum "apt package coreutils"
python3 -c 'import sys; assert sys.version_info >= (3, 11), "Python >= 3.11 needed"'

echo "== Python packages -> .venv"
if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv || { echo "python3 -m venv failed (apt package python3-venv)"; exit 1; }
fi
PIP_CACHE_DIR="$CODE/work/pip-cache" .venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt
.venv/bin/python - <<'PY'
import cvc5
tm = cvc5.TermManager(); s = cvc5.Solver(tm); s.setLogic("QF_FF")
F = tm.mkFiniteFieldSort("17"); x = tm.mkConst(F, "x")
s.assertFormula(tm.mkTerm(cvc5.Kind.EQUAL, tm.mkTerm(cvc5.Kind.FINITE_FIELD_MULT, x, x), tm.mkFiniteFieldElem("4", F)))
assert s.checkSat().isSat()
print("cvc5 finite fields ok")
PY

echo "== Node.js $NODE_VER -> tools/node"
if [[ ! -x tools/node/bin/node ]] || [[ "$(tools/node/bin/node --version)" != "$NODE_VER" ]]; then
  f="work/tmp/node-$NODE_VER-linux-x64.tar.gz"
  curl -fL --retry 3 -o "$f" "https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-x64.tar.gz"
  echo "$NODE_SHA  $f" | sha256sum -c -
  rm -rf tools/node && mkdir -p tools/node
  tar -xzf "$f" -C tools/node --strip-components=1
  rm -f "$f"
fi
tools/node/bin/node --version

echo "== circom $CIRCOM_VER -> tools/bin"
have_circom() { [[ -x tools/bin/circom ]] && tools/bin/circom --version 2>/dev/null | grep -q "${CIRCOM_VER#v}"; }
if ! have_circom; then
  if [[ $BUILD_CIRCOM == 0 ]]; then
    curl -fL --retry 3 -o tools/bin/circom \
      "https://github.com/iden3/circom/releases/download/$CIRCOM_VER/circom-linux-amd64" \
      && chmod +x tools/bin/circom || rm -f tools/bin/circom
    have_circom || { echo "circom binary not usable; rerun with --build-circom"; exit 1; }
  else
    need cc "apt package build-essential (C linker for Rust)"
    export RUSTUP_HOME="$CODE/tools/rust/rustup" CARGO_HOME="$CODE/tools/rust/cargo"
    if [[ ! -x "$CARGO_HOME/bin/cargo" ]]; then
      curl -fsSL -o work/tmp/rustup-init "https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init"
      chmod +x work/tmp/rustup-init
      work/tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain stable
    fi
    rm -rf work/tmp/circom-src
    git clone --depth 1 --branch "$CIRCOM_VER" https://github.com/iden3/circom.git work/tmp/circom-src
    (cd work/tmp/circom-src && CARGO_TARGET_DIR="$CODE/work/tmp/circom-target" "$CARGO_HOME/bin/cargo" build --release -q)
    cp work/tmp/circom-target/release/circom tools/bin/circom
    rm -rf work/tmp/circom-src work/tmp/circom-target
  fi
fi
tools/bin/circom --version

echo "== older circom releases (fallback for code written for circom 2.0/2.1) -> tools/bin"
for v in 2.1.9 2.0.9; do
  if ! tools/bin/circom-$v --version >/dev/null 2>&1; then
    curl -fL --retry 3 -o tools/bin/circom-$v \
      "https://github.com/iden3/circom/releases/download/v$v/circom-linux-amd64" \
      && chmod +x tools/bin/circom-$v || { rm -f tools/bin/circom-$v; echo "circom $v not downloaded (optional)"; }
  fi
  [[ -x tools/bin/circom-$v ]] && tools/bin/circom-$v --version
done

echo "== done. Disk used by setup:"
du -sh .venv tools 2>/dev/null
