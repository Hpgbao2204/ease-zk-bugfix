"""Component-level (modular) view of a compiled Circom circuit.

The .sym file names every wire by its signal path (main.a.b[2].out). Each
constraint is owned by the deepest component instance that contains all of
its wires, so the constraints of an instance p are the ones owned by p or by
any instance below it (S_p). The interface of p (which of its own signals
are inputs and which are outputs) comes from the `signal input` and
`signal output` declarations of the template whose declared signals match
the instance's own signals.

An instance is turned into a virtual circuit (JSON) with the iden3 wire
layout (0 = constant, then outputs, then inputs, then the rest), so that the
same determinism query phi(C) used for main can be asked of any instance.
Instances with equal shape (same constraints up to the instance prefix) are
checked once and counted for every copy.
"""
import hashlib
import json
import re
from pathlib import Path

from .characterise import strip_comments

IDX = re.compile(r"\[[^\]]*\]")


# ------------------------------------------------------------------ sources
def _resolve_include(inc, here, libs):
    for base in [here] + libs:
        f = (Path(base) / inc)
        if f.exists():
            return f.resolve()
    return None


def _template_bodies(text):
    """(name, body) of each template in a source text without comments."""
    out = []
    for m in re.finditer(r"\btemplate\s+(?:(?:parallel|custom)\s+)*(\w+)\s*\(", text):
        i = text.find("{", m.end())
        if i < 0:
            continue
        depth, j = 0, i
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[i + 1:j]))
    return out


DECL = re.compile(r"\bsignal\s+(?:private\s+)?(input|output)?\s*(\{[^}]*\})?\s*([^;]+);")


def templates_from_sources(entry, libs):
    """name -> {"in": set, "out": set, "all": set} for every template reachable
    from the entry file through include statements."""
    libs = [str(x) for x in libs]
    seen, todo, tpl = set(), [Path(entry).resolve()], {}
    while todo:
        f = todo.pop()
        if f in seen or not f.exists():
            continue
        seen.add(f)
        try:
            text = "\n".join(strip_comments(f.read_text(errors="replace")))
        except OSError:
            continue
        for inc in re.findall(r'\binclude\s+"([^"]+)"\s*;', text):
            g = _resolve_include(inc, f.parent, libs)
            if g:
                todo.append(g)
        for name, body in _template_bodies(text):
            d = {"in": set(), "out": set(), "all": set()}
            for kind, _, names in DECL.findall(body):
                for part in names.split(","):
                    base = IDX.sub("", part.split("<==")[0].split("<--")[0]).strip()
                    if not re.fullmatch(r"\w+", base):
                        continue
                    d["all"].add(base)
                    if kind == "input":
                        d["in"].add(base)
                    elif kind == "output":
                        d["out"].add(base)
            tpl.setdefault(name, []).append(d)
    return tpl


def match_interface(own_bases, tpl):
    """(inputs, outputs) base-name sets for an instance whose own signals
    have the given base names, or None if no template matches unambiguously."""
    exact, loose = [], []
    for name, decls in tpl.items():
        for d in decls:
            if not d["in"] and not d["out"]:
                continue
            if d["all"] == own_bases:
                exact.append((name, d))
            elif own_bases <= d["all"] and (d["in"] | d["out"]) <= own_bases:
                loose.append((name, d))
    cands = exact or loose
    if not cands:
        return None
    ios = {(frozenset(d["in"]), frozenset(d["out"])) for _, d in cands}
    if len(ios) != 1:
        return None
    i, o = next(iter(ios))
    return set(i), set(o), sorted({n for n, _ in cands})


# ------------------------------------------------------------------ tree
def _split(name):
    """main.a.b[2].c[1] -> ("main.a.b[2]", "c[1]")."""
    k = name.rfind(".")
    return (name[:k], name[k + 1:]) if k > 0 else ("", name)


def _parent(path):
    k = path.rfind(".")
    return path[:k] if k > 0 else ""


def _lca(a, b):
    if a == b or b.startswith(a + "."):
        return a
    if a.startswith(b + "."):
        return b
    pa, pb = a.split("."), b.split(".")
    k = 0
    while k < min(len(pa), len(pb)) and pa[k] == pb[k]:
        k += 1
    return ".".join(pa[:k])


ANON = re.compile(r"^([A-Za-z]\w*?)_(\d+)_(\d+)((?:\[\d+\])*)$")


def canonical_names(names):
    """Circom names anonymous components Template_<line>_<offset>, so any
    edit above them renames them. Replace the numbers by the rank of the
    call site among the anonymous calls of that template in the same parent
    (Template_a0, Template_a1, ...), which is stable across such edits."""
    sites = {}
    for n in names.values():
        segs = n.split(".")
        for k in range(1, len(segs)):
            m = ANON.match(segs[k])
            if m:
                sites.setdefault((".".join(segs[:k]), m.group(1)), set()).add((int(m.group(2)), int(m.group(3))))
    if not sites:
        return names
    rank = {key: {pos: r for r, pos in enumerate(sorted(v))} for key, v in sites.items()}
    cache = {}

    def canon(path_segs):
        out = [path_segs[0]]
        for k in range(1, len(path_segs)):
            m = ANON.match(path_segs[k])
            if m:
                key = (".".join(path_segs[:k]), m.group(1))
                r = rank[key][(int(m.group(2)), int(m.group(3)))]
                out.append(f"{m.group(1)}_a{r}{m.group(4)}")
            else:
                out.append(path_segs[k])
        return out

    res = {}
    for w, n in names.items():
        segs = n.split(".")
        comp = ".".join(segs[:-1])
        if comp not in cache:
            cache[comp] = ".".join(canon(segs[:-1])) if len(segs) > 1 else ""
        res[w] = (cache[comp] + "." if cache[comp] else "") + segs[-1]
    return res


class Tree:
    """Component instances of one compiled circuit."""

    def __init__(self, r1cs, names):
        self.r1cs = r1cs
        self.p = r1cs["prime"]
        raw = {w: ns[0] for w, ns in names.items()} if names and isinstance(next(iter(names.values())), list) else dict(names)
        self.name = canonical_names(raw)
        self.comp = {}
        for w, n in self.name.items():
            if w:
                self.comp[w] = _split(n)[0] or "main"
        self.inst = {"main"}
        for c in set(self.comp.values()):
            while c:
                if c in self.inst:
                    break
                self.inst.add(c)
                c = _parent(c)
        self.children = {i: [] for i in self.inst}
        for i in self.inst:
            if i != "main" and _parent(i) in self.children:
                self.children[_parent(i)].append(i)
        self.own = {i: [] for i in self.inst}
        for k, (a, b, c) in enumerate(r1cs["constraints"]):
            o = None
            for t in (a, b, c):
                for w in t:
                    if w:
                        cw = self.comp.get(w, "main")
                        o = cw if o is None else _lca(o, cw)
            self.own[o or "main"].append(k)
        self.wires = {i: [] for i in self.inst}
        for w, c in self.comp.items():
            self.wires[c].append(w)
        self.order = sorted(self.inst, key=lambda i: -i.count("."))   # leaves first
        self.size = {}
        for i in self.order:
            self.size[i] = len(self.own[i]) + sum(self.size[c] for c in self.children[i])
        self._shape = None

    # constraints of the subtree
    def subtree(self, i):
        out, todo = [], [i]
        while todo:
            j = todo.pop()
            out.extend(self.own[j])
            todo.extend(self.children[j])
        return out

    def _rel(self, i, w):
        if w == 0:
            return "1"
        n = self.name.get(w, f"_w{w}")
        return n[len(i) + 1:] if n.startswith(i + ".") else n

    def _norm_lc(self, t, i):
        p = self.p
        items = sorted((self._rel(i, w), v % p) for w, v in t.items() if v % p)
        if not items:
            return (), 1
        k = items[0][1]
        if k == 1:
            return tuple(items), 1
        inv = pow(k, p - 2, p)
        return tuple((n, v * inv % p) for n, v in items), k

    def _norm_con(self, k, i):
        a, b, c = self.r1cs["constraints"][k]
        na, ka = self._norm_lc(a, i)
        nb, kb = self._norm_lc(b, i)
        nc, kc = self._norm_lc(c, i)
        if na and nb:
            ab = ka * kb % self.p
            s = 1 if ab == 1 else pow(ab, self.p - 2, self.p)
            return ("q", tuple(sorted([na, nb])), tuple((n, v * kc * s % self.p) for n, v in nc))
        return ("l", nc)

    def shapes(self):
        """instance -> (own hash, subtree shape hash); hashes are relative to
        the instance prefix, so copies of a template instantiated with the
        same parameters get the same shape."""
        if self._shape is not None:
            return self._shape
        sh = {}
        for i in self.order:
            own = sorted(repr(self._norm_con(k, i)) for k in self.own[i])
            ho = hashlib.sha1("\n".join(own).encode()).hexdigest()
            kids = sorted((c[len(i) + 1:], sh[c][1]) for c in self.children[i])
            hs = hashlib.sha1((ho + repr(kids)).encode()).hexdigest()
            sh[i] = (ho, hs)
        self._shape = sh
        return sh

    def own_bases(self, i):
        out = set()
        for w in self.wires[i]:
            out.add(IDX.sub("", _split(self.name[w])[1]))
        return out

    def interface(self, i, tpl):
        """(input wires, output wires, template names) of instance i."""
        if i == "main":
            n_out = self.r1cs["n_out"]
            ins = list(range(1 + n_out, 1 + n_out + self.r1cs["n_pub"] + self.r1cs["n_prv"]))
            return ins, list(range(1, 1 + n_out)), ["main"]
        m = match_interface(self.own_bases(i), tpl)
        if m is None:
            return None
        bi, bo, names = m
        ins, outs = [], []
        for w in sorted(self.wires[i]):
            b = IDX.sub("", _split(self.name[w])[1])
            if b in bi:
                ins.append(w)
            elif b in bo:
                outs.append(w)
        return ins, outs, names

    def virtual(self, i, ins, outs):
        """Virtual circuit of instance i with the iden3 layout."""
        ks = self.subtree(i)
        used = set()
        for k in ks:
            for t in self.r1cs["constraints"][k]:
                used.update(t)
        used.discard(0)
        rest = sorted(used - set(ins) - set(outs))
        order = [0] + list(outs) + list(ins) + rest
        idx = {w: n for n, w in enumerate(order)}
        cons = [[[[idx[w], v] for w, v in t.items()] for t in self.r1cs["constraints"][k]] for k in ks]
        return {"prime": self.p, "n_wires": len(order), "n_out": len(outs), "n_pub": len(ins), "n_prv": 0,
                "constraints": cons, "names": {str(n): self._rel(i, w) for w, n in idx.items() if w},
                "instance": i}


def changed_instances(t_old, t_new):
    """Instances of the new circuit whose subtree shape differs from the
    instance with the same path in the old circuit (or that are new), the
    deepest of them (no changed child), and their lowest common ancestor."""
    so, sn = t_old.shapes(), t_new.shapes()
    changed = {i for i in t_new.inst if i not in so or so[i][1] != sn[i][1]}
    # an instance removed from the old circuit changes its parent
    for i in t_old.inst:
        if i not in sn and i != "main":
            j = _parent(i)
            while j and j not in t_new.inst:
                j = _parent(j)
            if j:
                changed.add(j)
    deepest = sorted(i for i in changed if not any(c in changed for c in t_new.children[i]))
    root = None
    for i in deepest:
        root = i if root is None else _lca(root, i)
    return changed, deepest, root or None


def chain(root):
    """root, its parent, ..., main."""
    out = []
    while root:
        out.append(root)
        if root == "main":
            break
        root = _parent(root)
    return out


def write_virtual(path, v):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as fh:
        json.dump({k: v[k] for k in v if k != "names"} | {"names": v["names"]}, fh)
