# Automating DFSan Wrapper Generation for External Libraries Using LLMs

[![CI](https://github.com/Aishu45/llm-dfsan-wrapper-gen/actions/workflows/ci.yml/badge.svg)](https://github.com/Aishu45/llm-dfsan-wrapper-gen/actions/workflows/ci.yml)

Code, data and paper for a study on using large language models to write taint
specifications for [LLVM DataFlowSanitizer (DFSan)](https://clang.llvm.org/docs/DataFlowSanitizer.html)
wrappers, and to turn them into compiled wrappers that are tested in a real DFSan program.

DFSan tracks taint inside instrumented code, but every external library function
needs an ABI-list entry, and often a hand-written `__dfsw_` wrapper, saying how
labels move across the call. Here an LLM sees only a function's name, C signature
and one-line description, and writes a JSON specification. `codegen.py` compiles
that into a DFSan wrapper, and `e2e.py` runs it under DFSan to check every label.

📄 Paper: [PDF](docs/Research_Paper.pdf) · [Limitations and future work](docs/limitations-and-future-work.md)

![System flow](docs/figures/system_flow.png)

## Pipeline

| Stage | File | What it does |
|---|---|---|
| Input | `data/functions.json` | 13 libc functions: name, signature, description |
| Prompt v1 (paper) | `src/prompts.py` | DFSan API rules, category→taint rules, JSON schema |
| Prompt v2 | `src/prompts_v2.py` | `__dfsw_` convention, byte vs. pointer labels, C-expression schema, 4 held-out few-shot examples |
| LLM | `src/main.py` | OpenRouter, temperature 0; v2 sends validation errors back once for a fix |
| Parser and validator | `src/parser.py` | Cleans output, checks keys; v2 also checks the schema and the spec against the signature |
| Wrapper generation | `src/codegen.py` | Spec → `abilist.txt`, `__dfsw_` wrappers in C, shims |
| End-to-end test | `src/e2e.py`, `tests/e2e/harness.c` | Compiles wrappers with `clang -fsanitize=dataflow`, runs 31 label checks |
| Field-level scoring | `src/evaluate.py` | Compares v1 JSON fields with LLVM (no compilation) |

## Results

Every function is tested by labelling each input separately (pointer values,
buffer bytes, sizes), calling it through the generated wrapper, and reading back
the labels of the return value and of written memory. Expected labels are what
LLVM's own wrappers produce. `tests/test_codegen.py` checks this against the
installed LLVM at every CI run.

*Exact* means every label is right. *Sound* means no taint is missing: extra
taint is allowed, because over-tainting gives false alarms, while under-tainting
misses real flows.

| Specs | Model | Exact | Sound |
|---|---|---|---|
| LLVM's built-in wrappers | n/a | 12/13 | 12/13 |
| Hand-written v2 reference specs | n/a | **13/13** | **13/13** |
| Paper run, prompt v1 (`results/output.json`) | gpt-3.5-turbo | 5/13 | 10/13 |
| Prompt v1 | gpt-4o-mini | 4/13 | 8/13 |
| Prompt v2, schema validation only | gpt-4o-mini | 3/13 | 4/13 |
| Prompt v2 + signature-based validation | gpt-4o-mini | 6/13 | 7/13 |

Per-function results and every failed check are in [`results/e2e.md`](results/e2e.md).
13 functions and one run per configuration is a small sample, so these numbers
show where things go wrong, not statistically significant differences.

### Findings

1. **The pipeline works end to end.** Hand-written v2 specs give 13/13 exact
   wrappers, so the schema can express all 13 functions and the generator and
   harness are correct. Any remaining error comes from the model's spec.
2. **Stock DFSan drops taint through `atoi`.** LLVM's ABI list marks it
   `uninstrumented` with no wrapper, so its result gets label 0. Every LLM run
   with a working `atoi` spec, and the reference spec, fixes this. Generated
   wrappers can fill real gaps in LLVM.
3. **v1 over-taints return values.** For `memcpy`/`strcpy`/`strcat`/`strncat`,
   LLVM returns only `dst`'s label, while v1 specs return `union(dst, src)`. v2
   fixed this in every run.
4. **v2 without type checks was worse.** The model marked buffer-reading
   functions such as `strlen` and `memcmp` as `functional`, which only sees
   pointer labels. It also stored a pointer's label into bytes instead of
   copying byte labels. Both mistakes can be detected from the signature alone.
   Once these checks were fed back, the model revised every flagged spec. That
   fixed `atoi`, `strlen` and `strcpy`, but `memcmp`/`bcmp` then lost their
   return label entirely.
5. **What still fails is the C expressions.** The model invented a helper
   (`dfs_read_len`, so `strnlen` failed to compile), misused `dfsw_cmp_len` as a
   string length, computed the append offset after the call (`strcat`), and in
   one case *cleared the input labels* of `bcmp`.
6. **Confidence is not informative.** Every v2 spec was marked
   `"confidence": "high"`, including the wrong ones.
7. **`gpt-4o-mini` copies the v1 template placeholder** `"type": "custom/functional/discard"`
   literally for all 13 functions. The v1 parser accepts it because it only checks
   that keys exist.
8. **`gpt-3.5-turbo` is retired on OpenRouter**, so the paper's run can no longer
   be reproduced exactly. Its output is kept in `results/output.json`.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
sudo apt-get install clang-18 libclang-rt-18-dev   # DFSan runtime, for codegen tests
pytest -q
```

Generate and test specs (needs an OpenRouter key):

```bash
cp .env.example .env    # add your key
export $(cat .env | xargs)
python src/main.py --prompt v2 --model openai/gpt-4o-mini --output results/runs/gpt-4o-mini/output_v2.json
python src/e2e.py results/runs/gpt-4o-mini/output_v2.json
```

Generate wrappers you can use in your own build:

```bash
python src/codegen.py ground_truth/reference_specs_v2.json build/
# build/abilist.txt, build/wrappers.c (compile without -fsanitize=dataflow), build/shims.c
```

Generated functions are named `my_<fn>` so they can be tested next to LLVM's
own libc wrappers. For a real library, remove `PREFIX` in `codegen.py`. Generated
code comes from LLM output: review it before use.

## Spec schema (v2)

```json
{
  "function": "strcat",
  "abi_type": "custom",
  "return_label": [{"from": "arg_label", "arg": "dst"}],
  "memory_effects": [
    {"op": "copy", "dst": "dst", "dst_offset": "strlen(dst)", "src": "src", "length": "strlen(src)"}
  ],
  "confidence": "high",
  "rationale": "Appends src at the end of dst; returns dst."
}
```

- `return_label`: `arg_label` is the label of an argument's value (for a
  pointer, of the pointer itself). `bytes` is the union of the labels of
  `length` bytes at that pointer.
- `memory_effects`: `copy` (byte labels src→dst), `clear` (set to 0),
  `set_from_arg` (set to a scalar argument's label). Optional `dst_offset`,
  `foreach` loops and `guard`.
- Lengths, offsets and guards are C expressions over parameter names and `ret`.

The v1 schema (paper) is documented in `src/prompts.py`. `codegen.py` reads
both. v1 has no field for an offset, so v1 `strcat`/`strncat` wrappers write at
the start of `dst`.

## Repository layout

```
data/functions.json                  input functions
src/prompts.py, src/prompts_v2.py    prompts
src/main.py                          LLM pipeline
src/parser.py                        output cleaning and validation
src/codegen.py                       spec -> DFSan wrappers
src/e2e.py, tests/e2e/harness.c      compile-and-run label tests
src/evaluate.py                      v1 field-level scoring
ground_truth/llvm_dfsan.json         LLVM's behaviour, with source references
ground_truth/reference_specs_v2.json hand-written v2 specs (13/13 exact)
results/output.json                  paper run (gpt-3.5-turbo, prompt v1)
results/runs/gpt-4o-mini/            v1 and v2 runs on gpt-4o-mini
results/e2e.md, results/evaluation.md reports
docs/                                paper, figure, limitations and future work
site/                                project website (GitHub Pages)
```

## Author

Aishwarya Gandhi, College of Information Sciences and Technology, Pennsylvania State University
