"""Finite-field SMT queries on R1CS with cvc5 (run as a separate process so
that time and memory can be capped from outside).

  python -m zkfix.smt query.json result.json

Query kinds:
  det     phi_2 / Eq. det: two witnesses with equal inputs in D_B (inputs
          < 2^B) that satisfy the constraints but give different outputs.
  extend  phi_1: does some witness of the circuit extend the fixed wire
          values (the mapped counterexample)?
  forge   inputs fixed to an honest input x0: a witness whose outputs
          differ from the honest outputs o0 (a forged statement for x0).
  exists  replay of a confirmed counterexample: is there any witness that
          agrees with the fixed wire values (the inputs, and the outputs
          when the counterexample is a wrong output)? Concrete propagation
          first, the solver only for what propagation leaves open.
"""
import json
import sys
import time


def _solver(prime, timeout_s, ff_solver):
    import cvc5
    from cvc5 import Kind
    tm = cvc5.TermManager()
    s = cvc5.Solver(tm)
    s.setLogic("QF_FF")
    s.setOption("produce-models", "true")
    s.setOption("tlimit-per", str(int(timeout_s * 1000)))
    if ff_solver:
        s.setOption("ff-solver", ff_solver)
    F = tm.mkFiniteFieldSort(str(prime))
    return tm, s, F, Kind


def _encode(tm, F, Kind, r1cs, var):
    zero = tm.mkFiniteFieldElem("0", F)
    consts = {}

    def const(v):
        if v not in consts:
            consts[v] = tm.mkFiniteFieldElem(str(v), F)
        return consts[v]

    def lc(t):
        terms = []
        for w, v in t.items():
            x = var(w)
            terms.append(x if v == 1 else tm.mkTerm(Kind.FINITE_FIELD_MULT, const(v), x))
        if not terms:
            return zero
        return terms[0] if len(terms) == 1 else tm.mkTerm(Kind.FINITE_FIELD_ADD, *terms)

    out = []
    for a, b, c in r1cs["constraints"]:
        out.append(tm.mkTerm(Kind.EQUAL, tm.mkTerm(Kind.FINITE_FIELD_MULT, lc(a), lc(b)), lc(c)))
    return out


def _bound(tm, s, F, Kind, x, bits):
    """x = sum b_i 2^i with b_i in {0,1}."""
    one = tm.mkFiniteFieldElem("1", F)
    acc = []
    for i in range(bits):
        b = tm.mkConst(F)
        s.assertFormula(tm.mkTerm(Kind.EQUAL, tm.mkTerm(Kind.FINITE_FIELD_MULT, b, b), b))
        acc.append(b if i == 0 else tm.mkTerm(Kind.FINITE_FIELD_MULT, tm.mkFiniteFieldElem(str(1 << i), F), b))
    s.assertFormula(tm.mkTerm(Kind.EQUAL, x, acc[0] if len(acc) == 1 else tm.mkTerm(Kind.FINITE_FIELD_ADD, *acc)))
    del one


def _linear(a, b, c, p):
    """If A*B=C is linear, return L with L(w)=0, else None."""
    def const(t):
        return all(w == 0 for w in t)
    if not a or not b:
        return {w: v % p for w, v in c.items()}
    if const(a) or const(b):
        k, other = (a.get(0, 0), b) if const(a) else (b.get(0, 0), a)
        L = {w: (k * v) % p for w, v in other.items()}
        for w, v in c.items():
            L[w] = (L.get(w, 0) - v) % p
        return {w: v for w, v in L.items() if v}
    return None


def _is_bool(a, b, c, p):
    """x*(x-1)=0 in any scaling/order -> x, else None."""
    if c or len(a) not in (1, 2) or len(b) not in (1, 2):
        return None
    for s, t in ((a, b), (b, a)):
        ws = [w for w in s if w != 0]
        wt = [w for w in t if w != 0]
        if len(ws) == 1 and len(s) == 1 and len(wt) == 1 and wt == ws and len(t) == 2:
            x = ws[0]
            if (t.get(0, 0) + t[x]) % p == 0:
                return x
    return None


def unique_wires(r1cs, inputs=None):
    """Wires whose value is determined by the inputs (Picus-style
    propagation over linear constraints and bit decompositions). Worklist
    version: a constraint is revisited only when one of its wires becomes
    known, so it scales to circuits with 10^5-10^6 constraints."""
    p = r1cs["prime"]
    n_out = r1cs["n_out"]
    if inputs is None:
        inputs = range(1 + n_out, 1 + n_out + r1cs["n_pub"] + r1cs["n_prv"])
    K = {0} | set(inputs)
    cons = r1cs["constraints"]
    bools = {x for x in (_is_bool(a, b, c, p) for a, b, c in cons) if x is not None}
    items = []                      # ("l", L) or ("q", a, b, c)
    for a, b, c in cons:
        L = _linear(a, b, c, p)
        items.append(("l", L) if L is not None else ("q", a, b, c))
    occ = {}
    for i, it in enumerate(items):
        ws = it[1].keys() if it[0] == "l" else set(it[1]) | set(it[2]) | set(it[3])
        for w in ws:
            if w:
                occ.setdefault(w, []).append(i)
    queue = list(range(len(items)))
    queued = [True] * len(items)

    def learn(ws):
        for w in ws:
            if w not in K:
                K.add(w)
                for j in occ.get(w, ()):
                    if not queued[j]:
                        queued[j] = True
                        queue.append(j)

    while queue:
        i = queue.pop()
        queued[i] = False
        it = items[i]
        if it[0] == "l":
            L = it[1]
            U = [w for w in L if w not in K]
            if not U:
                continue
            if len(U) == 1:
                learn(U)
                continue
            if all(w in bools for w in U):
                for j in U:
                    inv = pow(L[j], p - 2, p)
                    exps = []
                    for w in U:
                        t = L[w] * inv % p
                        if t & (t - 1) or t.bit_length() > 253:
                            break
                        exps.append(t.bit_length() - 1)
                    else:
                        if len(set(exps)) == len(exps) and sum(1 << e for e in exps) < p:
                            learn(U)
                            break
        else:
            _, a, b, c = it
            if all(w in K for w in a) and all(w in K for w in b):
                U = [w for w in c if w not in K]
                if len(U) == 1:
                    learn(U)
    return K


def concrete(r1cs, fixed):
    """Propagate concrete values from the fixed wires through linear rows,
    bit decompositions and rows with one unknown. Returns ("unsat", vals)
    if some row is violated or a decomposition has no Boolean solution,
    ("sat", vals) if every wire is assigned and every row holds, and
    ("open", vals) otherwise. Sound: every inferred value is forced."""
    p = r1cs["prime"]
    vals = {0: 1}
    vals.update({int(w): int(v) % p for w, v in fixed.items()})
    cons = r1cs["constraints"]
    bools = {x for x in (_is_bool(a, b, c, p) for a, b, c in cons) if x is not None}
    items = []
    for a, b, c in cons:
        L = _linear(a, b, c, p)
        items.append(("l", L) if L is not None else ("q", a, b, c))
    occ = {}
    for i, it in enumerate(items):
        ws = it[1].keys() if it[0] == "l" else set(it[1]) | set(it[2]) | set(it[3])
        for w in ws:
            if w:
                occ.setdefault(w, []).append(i)
    queue = list(range(len(items)))
    queued = [True] * len(items)

    def setv(w, v):
        vals[w] = v % p
        for j in occ.get(w, ()):
            if not queued[j]:
                queued[j] = True
                queue.append(j)

    def ev(t):
        return sum(v * vals[w] for w, v in t.items()) % p

    while queue:
        i = queue.pop()
        queued[i] = False
        it = items[i]
        if it[0] == "l":
            L = it[1]
            U = [w for w in L if w not in vals]
            r = sum(L[w] * vals[w] for w in L if w in vals) % p
            if not U:
                if r:
                    return "unsat", vals
                continue
            if len(U) == 1:
                setv(U[0], -r * pow(L[U[0]], p - 2, p))
                continue
            if all(w in bools for w in U):
                j = U[0]
                inv0 = pow(L[j], p - 2, p)
                ts = {w: L[w] * inv0 % p for w in U}
                exps = None
                for e0 in range(255):         # U[0] need not carry the lowest power
                    sc = pow(2, e0, p)
                    ex = {}
                    for w, t in ts.items():
                        t = t * sc % p
                        if t & (t - 1) or t.bit_length() > 254:
                            break
                        ex[w] = t.bit_length() - 1
                    else:
                        if min(ex.values()) == 0:
                            exps, inv = ex, inv0 * sc % p
                            break
                if exps is not None:
                    if len(set(exps.values())) == len(exps):
                        # integers c = v + j p in [0, sum 2^e] whose bits lie in the positions;
                        # one candidate: forced; none: no Boolean decomposition; more: aliasing, open
                        v = (-r) * inv % p
                        pos = set(exps.values())
                        top = sum(1 << e for e in pos)
                        fits = [c for c in range(v, top + 1, p)
                                if not any((c >> e) & 1 and e not in pos for e in range(c.bit_length()))]
                        if not fits:
                            return "unsat", vals
                        if len(fits) == 1:
                            for w, e in exps.items():
                                setv(w, (fits[0] >> e) & 1)
        else:
            _, a, b, c = it
            U = {w for t in (a, b, c) for w in t if w not in vals}
            if not U:
                if ev(a) * ev(b) % p != ev(c):
                    return "unsat", vals
                continue
            if len(U) == 1:
                (w,) = U
                ka, kb = all(x in vals for x in a), all(x in vals for x in b)
                if ka and kb:                         # unknown only in C
                    rest = sum(v * vals[x] for x, v in c.items() if x != w)
                    setv(w, (ev(a) * ev(b) - rest) * pow(c[w], p - 2, p))
                elif ka and w not in c and ev(a):     # A known, unknown in B only
                    A = ev(a)
                    rest = sum(v * vals[x] for x, v in b.items() if x != w)
                    setv(w, (ev(c) * pow(A, p - 2, p) - rest) * pow(b[w], p - 2, p))
                elif kb and w not in c and ev(b):     # B known, unknown in A only
                    B = ev(b)
                    rest = sum(v * vals[x] for x, v in a.items() if x != w)
                    setv(w, (ev(c) * pow(B, p - 2, p) - rest) * pow(a[w], p - 2, p))
    n = r1cs.get("n_wires") or 10 ** 18
    return ("sat" if len(vals) >= n else "open"), vals


def load_r1cs(q):
    """The circuit of a query: an iden3 .r1cs file (q["r1cs"]) or a virtual
    circuit written as JSON by zkfix.modular (q["vr1cs"])."""
    if q.get("vr1cs"):
        v = json.load(open(q["vr1cs"]))
        v["constraints"] = [tuple({int(w): int(x) for w, x in lc} for lc in con) for con in v["constraints"]]
        return v
    from .circom import read_r1cs
    return read_r1cs(q["r1cs"])


def _val(s, t):
    return int(s.getValue(t).getFiniteFieldValue())


def run_query(q):
    r1cs = load_r1cs(q)
    p = r1cs["prime"]
    tm, s, F, Kind = _solver(p, q["timeout_s"], q.get("ff_solver", ""))
    one = tm.mkFiniteFieldElem("1", F)
    n_out = r1cs["n_out"]
    inputs = list(range(1 + n_out, 1 + n_out + r1cs["n_pub"] + r1cs["n_prv"]))
    outputs = list(range(1, 1 + n_out))
    t0 = time.time()
    if q["kind"] == "det":
        if not outputs:
            return {"result": "no-outputs", "seconds": 0}
        K = unique_wires(r1cs)
        t_prop = round(time.time() - t0, 3)
        base = {"unique": len(K), "wires": r1cs["n_wires"], "constraints": len(r1cs["constraints"]),
                "outputs": len(outputs), "outputs_fixed": sum(o in K for o in outputs), "t_prop": t_prop}
        if all(o in K for o in outputs):
            return {"result": "unsat", "seconds": t_prop, "by": "propagation", **base}
        cap = q.get("smt_cap") or 0
        if cap and len(r1cs["constraints"]) > cap:
            return {"result": "unknown", "seconds": t_prop, "by": "cap", **base}
        v1, v2 = {0: one}, {0: one}

        def var1(w):
            if w not in v1:
                v1[w] = tm.mkConst(F, f"a{w}")
            return v1[w]

        def var2(w):
            if w in K:          # determined by the inputs: same in both copies
                return var1(w)
            if w not in v2:
                v2[w] = tm.mkConst(F, f"b{w}")
            return v2[w]

        for f in _encode(tm, F, Kind, r1cs, var1) + _encode(tm, F, Kind, r1cs, var2):
            s.assertFormula(f)
        for w in inputs:
            _bound(tm, s, F, Kind, var1(w), q["bits"])
        diff = [tm.mkTerm(Kind.NOT, tm.mkTerm(Kind.EQUAL, var1(o), var2(o))) for o in outputs]
        s.assertFormula(diff[0] if len(diff) == 1 else tm.mkTerm(Kind.OR, *diff))
        r = s.checkSat()
        res = {"result": "sat" if r.isSat() else "unsat" if r.isUnsat() else "unknown",
               "seconds": round(time.time() - t0, 3), "by": "smt", **base}
        if r.isSat():
            res["w1"] = {str(w): _val(s, t) % p for w, t in v1.items() if w}
            res["w2_out"] = {str(o): _val(s, var2(o)) % p for o in outputs}
        return res
    if q["kind"] == "forge":
        # concrete-input forgery: the inputs are fixed to an honest input x0;
        # is there a witness with an output different from the honest one?
        if not outputs:
            return {"result": "no-outputs", "seconds": 0}
        fixed = {int(k): int(v) % p for k, v in q["fixed"].items()}
        out0 = {int(k): int(v) % p for k, v in q["out0"].items()}
        K = unique_wires(r1cs)
        t_prop = round(time.time() - t0, 3)
        base = {"constraints": len(r1cs["constraints"]), "outputs": len(outputs),
                "outputs_fixed": sum(o in K for o in outputs), "t_prop": t_prop}
        if all(o in K for o in outputs):
            return {"result": "unsat", "seconds": t_prop, "by": "propagation", **base}
        cap = q.get("smt_cap") or 0
        if cap and len(r1cs["constraints"]) > cap:
            return {"result": "unknown", "seconds": t_prop, "by": "cap", **base}
        vs = {0: one}

        def var(w):
            if w not in vs:
                vs[w] = tm.mkFiniteFieldElem(str(fixed[w]), F) if w in fixed else tm.mkConst(F, f"x{w}")
            return vs[w]

        for f in _encode(tm, F, Kind, r1cs, var):
            s.assertFormula(f)
        diff = [tm.mkTerm(Kind.NOT, tm.mkTerm(Kind.EQUAL, var(o), tm.mkFiniteFieldElem(str(out0.get(o, 0)), F)))
                for o in outputs]
        s.assertFormula(diff[0] if len(diff) == 1 else tm.mkTerm(Kind.OR, *diff))
        r = s.checkSat()
        res = {"result": "sat" if r.isSat() else "unsat" if r.isUnsat() else "unknown",
               "seconds": round(time.time() - t0, 3), "by": "smt", **base}
        if r.isSat():
            res["forged_out"] = {str(o): _val(s, var(o)) % p for o in outputs}
        return res
    if q["kind"] == "extend":
        fixed = {int(k): int(v) for k, v in q["fixed"].items()}
        vs = {0: one}

        def var(w):
            if w not in vs:
                vs[w] = tm.mkFiniteFieldElem(str(fixed[w] % p), F) if w in fixed else tm.mkConst(F, f"x{w}")
            return vs[w]

        for f in _encode(tm, F, Kind, r1cs, var):
            s.assertFormula(f)
        r = s.checkSat()
        return {"result": "sat" if r.isSat() else "unsat" if r.isUnsat() else "unknown",
                "seconds": round(time.time() - t0, 3)}
    if q["kind"] == "exists":
        fixed = {int(k): int(v) % p for k, v in q["fixed"].items()}
        st, vals = concrete(r1cs, fixed)
        t_prop = round(time.time() - t0, 3)
        base = {"constraints": len(r1cs["constraints"]), "wires": r1cs["n_wires"], "known": len(vals),
                "t_prop": t_prop}
        if st != "open":
            return {"result": st, "seconds": t_prop, "by": "propagation", **base}
        cap = q.get("smt_cap") or 0
        if cap and len(r1cs["constraints"]) > cap:
            return {"result": "unknown", "seconds": t_prop, "by": "cap", **base}
        vs = {0: one}

        def var(w):
            if w not in vs:
                vs[w] = tm.mkFiniteFieldElem(str(vals[w]), F) if w in vals else tm.mkConst(F, f"x{w}")
            return vs[w]

        for f in _encode(tm, F, Kind, r1cs, var):
            s.assertFormula(f)
        r = s.checkSat()
        return {"result": "sat" if r.isSat() else "unsat" if r.isUnsat() else "unknown",
                "seconds": round(time.time() - t0, 3), "by": "smt", **base}
    raise ValueError(q["kind"])


def main():
    q = json.load(open(sys.argv[1]))
    try:
        res = run_query(q)
    except Exception as exc:
        res = {"result": "error", "error": f"{type(exc).__name__}: {exc}"[:300]}
    with open(sys.argv[2], "w") as fh:
        json.dump(res, fh)


if __name__ == "__main__":
    main()
