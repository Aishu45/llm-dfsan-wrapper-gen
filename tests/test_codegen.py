import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import codegen  # noqa: E402
import e2e  # noqa: E402
from parser import validate_v2  # noqa: E402


def test_signature_parsing():
    sig = codegen.Signature("void *memcpy(void *dst, const void *src, size_t n)")
    assert sig.name == "memcpy"
    assert sig.returns_pointer
    assert [(p.ctype, p.name) for p in sig.params] == [("void *", "dst"), ("const void *", "src"), ("size_t", "n")]
    assert [p.is_pointer for p in sig.params] == [True, True, False]


def test_signature_struct_params():
    sig = codegen.Signature(
        "int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags, struct timespec *timeout)")
    assert [p.name for p in sig.params] == ["sockfd", "msgvec", "vlen", "flags", "timeout"]
    assert sig.param("msgvec").ctype == "struct mmsghdr *"
    assert not sig.returns_pointer


def test_dfsw_declaration():
    sig = codegen.Signature("size_t strlen(const char *s)")
    assert codegen.dfsw_decl(sig) == (
        "size_t __dfsw_my_strlen(const char *s, dfsan_label s_label, dfsan_label *ret_label)")


def _params(signature):
    sig = codegen.Signature(signature)
    return [p.name for p in sig.params], [p.name for p in sig.params if p.is_pointer]


def test_reference_specs_pass_validator():
    sigs = codegen.load_signatures()
    for spec in json.loads((ROOT / "ground_truth" / "reference_specs_v2.json").read_text()):
        sig = sigs[spec["function"]]
        names = [p.name for p in sig.params]
        pointers = [p.name for p in sig.params if p.is_pointer]
        assert validate_v2(spec, names, pointers) == [], spec["function"]


def test_validator_rejects_functional_on_pointer_args():
    names, pointers = _params("size_t strlen(const char *s)")
    spec = {"function": "strlen", "abi_type": "functional", "return_label": [], "memory_effects": []}
    assert validate_v2(spec, names) == []                 # schema-only passes
    assert validate_v2(spec, names, pointers) != []       # type checks catch it


def test_validator_rejects_set_from_pointer():
    names, pointers = _params("char *strcpy(char *dst, const char *src)")
    spec = {"function": "strcpy", "abi_type": "custom",
            "return_label": [{"from": "arg_label", "arg": "dst"}],
            "memory_effects": [{"op": "set_from_arg", "dst": "dst", "arg": "src", "length": "strlen(src) + 1"}]}
    assert any("copy" in e for e in validate_v2(spec, names, pointers))


def _dfsan_available():
    if shutil.which(e2e.CC) is None:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "t.c"
        src.write_text("#include <sanitizer/dfsan_interface.h>\nint main(void){return 0;}\n")
        res = subprocess.run([e2e.CC, "-fsanitize=dataflow", str(src), "-o", str(Path(tmp) / "t")],
                             capture_output=True)
        return res.returncode == 0


needs_dfsan = pytest.mark.skipif(not _dfsan_available(), reason="clang with DFSan runtime not installed")


@needs_dfsan
def test_harness_expectations_match_llvm():
    """The harness's expected labels are LLVM's real behaviour (atoi aside: LLVM drops it)."""
    with tempfile.TemporaryDirectory() as tmp:
        per_fn = e2e.score(e2e.run(e2e.build_llvm(Path(tmp))))
    assert [fn for fn, d in per_fn.items() if not d["exact"]] == ["atoi"]


@needs_dfsan
def test_reference_specs_generate_exact_wrappers():
    """Hand-written v2 specs -> generated wrappers reproduce LLVM's labels exactly."""
    with tempfile.TemporaryDirectory() as tmp:
        exe, broken = e2e.build_wrapped(ROOT / "ground_truth" / "reference_specs_v2.json", Path(tmp))
        per_fn = e2e.score(e2e.run(exe))
    assert not broken
    assert len(per_fn) == 13
    assert {fn: d["fails"] for fn, d in per_fn.items() if not d["exact"]} == {}
