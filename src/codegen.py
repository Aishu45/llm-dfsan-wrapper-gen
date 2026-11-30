"""Generate DFSan wrappers from WrapperSpecs.

Given a spec file (v1 = schema from prompts.py, v2 = schema from prompts_v2.py)
and data/functions.json, write into an output directory:

  abilist.txt  - DFSan ABI list entries for every function
  wrappers.c   - __dfsw_ custom wrappers (compile WITHOUT -fsanitize=dataflow)
  shims.c      - uninstrumented forwarders my_F -> F
  shims.h      - prototypes for my_F

Wrapped functions are exposed as `my_<name>` (e.g. my_memcpy) so they can be
treated as an opaque external library without colliding with the wrappers
LLVM already ships for libc. For a real library, drop the prefix.

Usage:
  python src/codegen.py results/output.json build/v1
  python src/codegen.py results/output_v2.json build/v2
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FUNCTIONS_FILE = ROOT / "data" / "functions.json"
PREFIX = "my_"

HEADERS = """#define _GNU_SOURCE
#include <sanitizer/dfsan_interface.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/socket.h>
#include <time.h>

/* Helpers that v2 spec expressions may use. */
static inline size_t dfsw_cmp_len(const void *a, const void *b, size_t n) {
  /* bytes a memcmp-style comparison reads: up to and including the first difference */
  const unsigned char *x = a, *y = b;
  size_t i = 0;
  while (i < n && x[i] == y[i]) ++i;
  return i < n ? i + 1 : n;
}
"""


# --------------------------------------------------------------------------- #
# Signatures
# --------------------------------------------------------------------------- #

class Param:
    def __init__(self, ctype, name):
        self.ctype = ctype
        self.name = name

    @property
    def is_pointer(self):
        return "*" in self.ctype


class Signature:
    def __init__(self, text):
        m = re.match(r"\s*(.+?)\s*\b(\w+)\s*\((.*)\)\s*;?\s*$", text)
        if not m:
            raise ValueError(f"cannot parse signature: {text}")
        ret, self.name, params = m.groups()
        # "void *memcpy" leaves the "*" attached to the return type
        self.ret_type = ret.strip()
        self.params = []
        for p in filter(None, (x.strip() for x in params.split(","))):
            pm = re.match(r"(.+?)(\w+)$", p)
            self.params.append(Param(pm.group(1).strip(), pm.group(2)))

    @property
    def returns_pointer(self):
        return "*" in self.ret_type

    def param(self, name):
        return next((p for p in self.params if p.name == name), None)

    def decl(self, name, extra=()):
        args = [f"{p.ctype} {p.name}".replace("* ", "*") for p in self.params]
        args += list(extra)
        return f"{self.ret_type} {name}({', '.join(args) or 'void'})".replace("* ", "*")

    def call(self, name):
        return f"{name}({', '.join(p.name for p in self.params)})"


def load_signatures():
    funcs = json.loads(FUNCTIONS_FILE.read_text())
    return {f["name"]: Signature(f["signature"]) for f in funcs}


def dfsw_decl(sig):
    extra = [f"dfsan_label {p.name}_label" for p in sig.params] + ["dfsan_label *ret_label"]
    return sig.decl(f"__dfsw_{PREFIX}{sig.name}", extra)


def union_expr(terms):
    terms = [t for t in terms if t]
    if not terms:
        return "0"
    expr = terms[0]
    for t in terms[1:]:
        expr = f"dfsan_union({expr}, {t})"
    return expr


# --------------------------------------------------------------------------- #
# v1 specs (prompts.py schema): interpret the loosely-typed fields
# --------------------------------------------------------------------------- #

def _v1_length_expr(sig, ptr, size_arg):
    """Bytes of *ptr that a pointer dependency refers to."""
    has_size = bool(size_arg) and sig.param(size_arg) is not None
    if "char" in ptr.ctype:
        if has_size:
            return f"strnlen({ptr.name}, {size_arg}) < {size_arg} ? strnlen({ptr.name}, {size_arg}) + 1 : {size_arg}"
        return f"strlen({ptr.name}) + 1"
    if "void" in ptr.ctype:
        return size_arg if has_size else "1"
    return f"sizeof(*{ptr.name})"  # typed struct pointer: one element


def v1_body(spec, sig):
    """Return (abi_type, list of C lines) for a v1 spec.

    Interpretation rules (documented in README):
      * scalar arg in return_depends_on        -> that arg's label
      * pointer arg, function returns a pointer -> the pointer's label
      * pointer arg, function returns a value   -> labels of the pointed-to bytes
        (length = size_argument if it is a parameter, else strlen+1 for char*)
      * memory_write with pointer source        -> copy byte labels source->target
        at offset 0 (v1 has no field for an offset)
      * memory_write with scalar source         -> label target with that arg's label
    """
    tp = spec.get("taint_propagation", {})
    abi = (spec.get("dfsan_mapping", {}).get("type") or "custom").strip().lower()
    if abi not in ("custom", "functional", "discard"):
        abi = "custom"
    if abi != "custom":
        return abi, []

    size_arg = (tp.get("size_argument") or "").strip()
    pre, post, ret_terms = [], [], []

    for i, dep in enumerate(tp.get("return_depends_on") or []):
        p = sig.param(dep)
        if p is None:
            continue
        if not p.is_pointer or sig.returns_pointer:
            ret_terms.append(f"{p.name}_label")
        else:
            pre.append(f"dfsan_label __dep{i} = dfsan_read_label({p.name}, {_v1_length_expr(sig, p, size_arg)});")
            ret_terms.append(f"__dep{i}")

    if tp.get("memory_write"):
        tgt = sig.param((tp.get("memory_target") or "").strip())
        src = sig.param((tp.get("memory_source") or "").strip())
        if tgt is not None and tgt.is_pointer:
            if src is not None and src.is_pointer:
                n = _v1_length_expr(sig, src, size_arg)
                pre.append(f"size_t __n = {n};")
                post.append(f"for (size_t i = 0; i < __n; ++i)")
                post.append(f"  dfsan_set_label(dfsan_read_label((const char *){src.name} + i, 1), (char *){tgt.name} + i, 1);")
            elif src is not None:
                count = size_arg if sig.param(size_arg) else "1"
                post.append(f"dfsan_set_label({src.name}_label, {tgt.name}, sizeof(*{tgt.name}) * {count});")
            else:
                count = size_arg if sig.param(size_arg) else "1"
                post.append(f"dfsan_set_label(0, {tgt.name}, sizeof(*{tgt.name}) * {count});")

    return abi, _assemble(sig, pre, post, union_expr(ret_terms))


# --------------------------------------------------------------------------- #
# v2 specs (prompts_v2.py schema): explicit C expressions
# --------------------------------------------------------------------------- #

def v2_body(spec, sig):
    abi = spec["abi_type"]
    if abi != "custom":
        return abi, []

    pre, post, terms = [], [], []
    for i, src in enumerate(spec.get("return_label", [])):
        if src["from"] == "arg_label":
            terms.append(f"{src['arg']}_label")
        elif src["from"] == "bytes":
            when = pre if src.get("when", "before") == "before" else post
            when.append(f"dfsan_label __ret{i} = dfsan_read_label({src['arg']}, {src['length']});")
            terms.append(f"__ret{i}")

    for i, eff in enumerate(spec.get("memory_effects", [])):
        when = eff.get("when", "after")
        loops = eff.get("foreach", [])
        lines = []
        dst = eff["dst"]
        if eff.get("dst_offset"):
            # offsets are measured before the call (e.g. strlen(dst) for strcat)
            pre.append(f"size_t __off{i} = {eff['dst_offset']};")
            dst = f"(char *)({dst}) + __off{i}"
        if eff["op"] == "copy":
            if not loops and when == "after":
                pre.append(f"size_t __len{i} = {eff['length']};")
                length = f"__len{i}"
            else:
                length = eff["length"]
            lines.append(f"for (size_t k = 0; k < (size_t)({length}); ++k)")
            lines.append(f"  dfsan_set_label(dfsan_read_label((const char *)({eff['src']}) + k, 1), (char *)({dst}) + k, 1);")
        elif eff["op"] == "clear":
            lines.append(f"dfsan_set_label(0, (void *)({dst}), {eff['length']});")
        elif eff["op"] == "set_from_arg":
            lines.append(f"dfsan_set_label({eff['arg']}_label, (void *)({dst}), {eff['length']});")
        else:
            raise ValueError(f"unknown memory op {eff['op']}")
        indent = ""
        wrapped = []
        for loop in loops:
            wrapped.append(f"{indent}for (size_t {loop['var']} = 0; {loop['var']} < (size_t)({loop['count']}); ++{loop['var']}) {{")
            indent += "  "
        wrapped += [indent + ln for ln in lines]
        for _ in loops:
            indent = indent[:-2]
            wrapped.append(f"{indent}}}")
        if eff.get("guard"):
            wrapped = [f"if ({eff['guard']}) {{"] + ["  " + w for w in wrapped] + ["}"]
        (pre if when == "before" else post).extend(wrapped)

    return abi, _assemble(sig, pre, post, union_expr(terms))


# --------------------------------------------------------------------------- #

def _assemble(sig, pre, post, ret_label):
    lines = [dfsw_decl(sig) + " {"]
    lines += ["  " + ln for ln in pre]
    is_void = sig.ret_type == "void"
    call = sig.call(sig.name)
    lines.append(f"  {call};" if is_void else f"  {sig.ret_type} ret = {call};".replace("* ret", " *ret").replace("  *ret", " *ret"))
    lines += ["  " + ln for ln in post]
    lines.append(f"  *ret_label = {ret_label};")
    if not is_void:
        lines.append("  return ret;")
    lines.append("}")
    return lines


def detect_version(specs):
    return "v2" if specs and "abi_type" in specs[0] else "v1"


def generate(specs, out_dir, force_discard=()):
    sigs = load_signatures()
    version = detect_version(specs)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    abilist, wrappers, shims, protos = [], [HEADERS], [HEADERS], []
    wrappers.append(f"/* Generated by src/codegen.py from {version} specs. Review before use. */\n")

    for spec in specs:
        name = spec["function"]
        sig = sigs.get(name)
        if sig is None:
            print(f"skip {name}: no signature in functions.json", file=sys.stderr)
            continue
        if name in force_discard:
            abi, body = "discard", []
        else:
            abi, body = (v2_body if version == "v2" else v1_body)(spec, sig)
        abilist.append(f"fun:{PREFIX}{name}=uninstrumented")
        abilist.append(f"fun:{PREFIX}{name}={abi}")
        if body:
            wrappers.append("\n".join(body) + "\n")
        protos.append(sig.decl(PREFIX + name) + ";")
        shims.append(f"{sig.decl(PREFIX + name)} {{ return {sig.call(name)}; }}")

    (out_dir / "abilist.txt").write_text("\n".join(abilist) + "\n")
    (out_dir / "wrappers.c").write_text("\n".join(wrappers))
    (out_dir / "shims.c").write_text("\n".join(shims) + "\n")
    (out_dir / "shims.h").write_text(
        "#pragma once\n#define _GNU_SOURCE\n#include <stddef.h>\n#include <sys/socket.h>\n#include <time.h>\n"
        + "\n".join(protos) + "\n"
    )
    return version


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    specs = json.loads(Path(argv[1]).read_text())
    version = generate(specs, argv[2])
    print(f"Generated {version} wrappers for {len(specs)} specs in {argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
