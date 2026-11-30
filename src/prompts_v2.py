"""Prompt v2: a schema precise enough to generate wrapper code from.

Changes from prompts.py (v1), each aimed at an error seen in results/output.json:
  * explains the __dfsw_ calling convention and that a function returning one
    of its pointer arguments returns that argument's *pointer* label
    (v1 over-tainted memcpy/strcpy/strcat/strncat with union(dst, src))
  * separates a pointer's own label from the labels of the bytes it points to,
    and exposes dfsan_read_label semantics (v1 only offered get/set/union)
  * no blanket "comparison = union of all inputs" rule (v1 added n to memcmp/bcmp)
  * no invented "UNINIT" label for allocators (v1 invented a shadow write for malloc)
  * explains that functions bringing data in from outside the process clear
    labels on what they write (v1 tainted recvmmsg buffers from sockfd)
  * offsets and lengths are explicit C expressions (v1 could not say "append
    at the end of dst", so strcat/strncat wrote labels at the wrong place)
  * a confidence field so the model can flag functions it is unsure about
  * few-shot examples use functions that are NOT in the evaluation set
"""

import json

SCHEMA = """{
  "function": "<name>",
  "abi_type": "custom" | "functional" | "discard",
  "return_label": [
    {"from": "arg_label", "arg": "<param>"},
    {"from": "bytes", "arg": "<pointer param>", "length": "<C expr>"}
  ],
  "memory_effects": [
    {"op": "copy", "dst": "<C expr>", "dst_offset": "<C expr, optional>", "src": "<C expr>", "length": "<C expr>"},
    {"op": "clear", "dst": "<C expr>", "length": "<C expr>"},
    {"op": "set_from_arg", "dst": "<C expr>", "arg": "<param>", "length": "<C expr>"}
  ],
  "confidence": "high" | "low",
  "rationale": "<one sentence>"
}"""

EXAMPLES = [
    {
        "signature": "void *memset(void *s, int c, size_t n)",
        "spec": {
            "function": "memset",
            "abi_type": "custom",
            "return_label": [{"from": "arg_label", "arg": "s"}],
            "memory_effects": [{"op": "set_from_arg", "dst": "s", "arg": "c", "length": "n"}],
            "confidence": "high",
            "rationale": "Every written byte takes the value (and label) of c; returns s.",
        },
    },
    {
        "signature": "int toupper(int c)",
        "spec": {
            "function": "toupper",
            "abi_type": "functional",
            "return_label": [],
            "memory_effects": [],
            "confidence": "high",
            "rationale": "Pure function of its scalar argument.",
        },
    },
    {
        "signature": "ssize_t read(int fd, void *buf, size_t count)",
        "spec": {
            "function": "read",
            "abi_type": "custom",
            "return_label": [],
            "memory_effects": [{"op": "clear", "dst": "buf", "length": "ret", "guard": "ret > 0"}],
            "confidence": "high",
            "rationale": "Bytes come from outside the process; DFSan clears their labels and the user labels sources explicitly.",
        },
    },
    {
        "signature": "void *calloc(size_t nmemb, size_t size)",
        "spec": {
            "function": "calloc",
            "abi_type": "discard",
            "return_label": [],
            "memory_effects": [],
            "confidence": "high",
            "rationale": "The returned pointer is not derived from data; new memory already has label 0.",
        },
    },
]


def build_prompt_v2(function):
    examples = "\n\n".join(
        f"Signature: {e['signature']}\n{json.dumps(e['spec'], indent=2)}" for e in EXAMPLES
    )
    return f"""You are an expert in LLVM DataFlowSanitizer (DFSan). Write a taint
specification for an uninstrumented C library function. It will be compiled into
a DFSan custom wrapper, so it must be exact.

## How DFSan wrappers work
- abi_type "functional": return label = union of all argument labels; no memory
  effects. Use only for pure functions of scalar arguments.
- abi_type "discard": return label = 0, no memory effects.
- abi_type "custom": a wrapper with signature
    RET __dfsw_F(<params>, dfsan_label <p>_label for each param, dfsan_label *ret_label)
  calls the real function, then updates shadow memory and sets *ret_label.
- <p>_label is the label of the argument VALUE. For a pointer argument this is
  the label of the pointer itself, not of the bytes it points to.
- Labels of pointed-to bytes are read with dfsan_read_label(ptr, length). In
  the schema this is {{"from": "bytes", "arg": ..., "length": ...}}.
- If the function returns one of its pointer arguments (e.g. returns dst), the
  return label is that argument's arg_label and nothing else.
- A scalar result computed from buffer contents depends on the BYTES actually
  read, not on the pointer labels and not on size arguments unless the size
  bounds what is read.
- Functions that bring data into the process from outside (I/O, sockets) do
  not propagate argument labels into the data; they CLEAR the labels of the
  bytes they write. The user labels external sources explicitly.
- Allocators do not write labels; new memory already has label 0.

## Expressions
"length", "dst", "src", "dst_offset", "count" and "guard" are C expressions over
the parameter names. Memory effects run after the call and may use `ret`.
"dst_offset" and the "length" of a copy are measured BEFORE the call (so
"strlen(dst)" means the original length). Optional "foreach":
[{{"var": "i", "count": "<expr>"}}] loops over arrays. Optional "guard": a C
condition. Helper: dfsw_cmp_len(a, b, n) = number of bytes a memcmp-style
comparison reads (up to and including the first difference).

## Output
Return ONLY one JSON object, no markdown, with this schema:
{SCHEMA}

Set "confidence" to "low" if you are unsure of the function's behaviour.

## Examples
{examples}

## Function
Name: {function['name']}
Signature: {function['signature']}
Description: {function['description']}
"""
