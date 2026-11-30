# Limitations and Future Work

This document records open issues in the current version of the paper
(`Research_Paper.docx`), the evidence from the repository that addresses them,
and the revisions planned for the next draft.

## 1. Planned revisions to the paper

### 1.1 Evaluation methodology

- **Ground truth.** The 85% agreement in the first draft was measured against a
  hand-written `specs.json`. The repository now uses a ground truth derived
  directly from LLVM's DFSan sources (`ground_truth/llvm_dfsan.json`, from
  `done_abilist.txt` and `dfsan_custom.cpp`), which is reproducible and
  independent of our own judgement.
- **Scoring rule.** The draft reports 9 full matches, 3 partial matches and 1
  mismatch out of 13 functions. Depending on how partial matches are counted,
  this gives 69% (full matches only), 81% (partial = ½) or 85% (11/13). The
  next draft will state the rule explicitly.
- **Behavioural metric.** The next draft will replace field-level agreement
  with the end-to-end result from `src/e2e.py`, which compiles each spec into a
  DFSan wrapper and checks the actual labels:

  | Specs | Exact | Sound |
  |---|---|---|
  | First draft (gpt-3.5-turbo, prompt v1) | 5/13 | 10/13 |
  | Prompt v1, gpt-4o-mini | 4/13 | 8/13 |
  | Prompt v2, gpt-4o-mini | 6/13 | 7/13 |
  | Reference specs | 13/13 | 13/13 |

  The *sound* / *not sound* split corresponds directly to the paper's
  discussion of over-tainting (false positives) and under-tainting (false
  negatives).

### 1.2 Consistency between sections

- **Wrapper generation.** The abstract says specifications are automatically
  converted into working wrapper code, while Figure 1 and Section III.7 call
  this a future step. `src/codegen.py` now implements it, so the figure and
  Section III.7 will be updated.
- **Models.** The experiment used `gpt-3.5-turbo`. The conclusion's statements
  about GPT-4 and Claude 3.5 will be framed as related work, not as results of
  this study.
- **Prompting strategies.** The Evaluation section names chain-of-thought, task
  decomposition and progressive prompting. Prompt v1 is a single-shot prompt,
  so these sections will be reworded to describe what was actually used.
  Prompt v2 adds few-shot examples and a validation-feedback loop.

### 1.3 Table 1 corrections

Comparing Table 1 with LLVM's implementation:

| Function | Draft verdict | LLVM behaviour | Revision |
|---|---|---|---|
| memcpy | Match | Return label is `dst`'s label only; bytes copied with their labels | The LLM returns `union(dst, src)`: over-taint, change to Partial |
| bcmp / memcmp | Match | Label 0 by default (`strict_data_dependencies=1`); otherwise union of the bytes compared up to the first difference; `n` ignored | The LLM adds `n` and uses pointer labels: change to Partial |
| strcpy | Match | Return label is `dst`'s label; bytes copied | Same over-taint as memcpy; mark Partial, consistent with strncpy/strcat |
| atoi | Match | Not in LLVM's ABI list; taint is dropped | Note that LLVM has no wrapper (see 2.1) |
| strlen / strnlen | Match | Label 0 by default; otherwise union of bytes read (+ `maxlen`) | Agrees with non-strict mode |
| malloc | Match | `discard` | Correct type; "UNINIT" is not a DFSan concept (new memory has label 0) |
| isdigit | Match | `functional` | Return label correct, but the LLM chose `custom` |
| recvmmsg | Mismatch | Clears the labels of received data; return label 0 | DFSan leaves source labelling to the user, so the expected behaviour is "clear", not "assign taint" |

### 1.4 Citations

- **CVE-2021-35942** is cited as an incorrect DFSan wrapper for `atoi`. NVD lists
  it as a glibc `wordexp` out-of-bounds read. Replace it or remove it.
- **DTA++** is attributed to reference [1], which is Newsome & Song (NDSS 2005).
  DTA++ is Kang, McCamant, Poosankam and Song (NDSS 2011); add it as its own
  reference.
- **LLM-assisted labelling function generation** is cited as "Liu et al. [2]".
  Reference [2] is Bao et al. (ISMM 2022); the labelling-function paper is
  Zhang et al. [7].
- In-text numbers [5]–[12] appear shifted relative to the reference list and
  will be rechecked one by one.

## 2. New findings to include

### 2.1 LLVM itself loses taint through `atoi`

Stock DFSan marks `atoi` as `uninstrumented` with no wrapper, so its result
always has label 0. Every LLM-generated `atoi` spec models it correctly (the
result depends on the characters parsed). This is a concrete example of the
paper's motivation: manually maintained ABI lists have gaps that automated
specification can fill.

### 2.2 Validation feedback matters more than the prompt alone

With prompt v2 and schema-only validation, gpt-4o-mini scored 3/13 exact,
below prompt v1. It marked buffer-reading functions (`strlen`, `memcmp`,
`atoi`) as `functional`, which only sees pointer labels, and it stored a
pointer's label into bytes instead of copying byte labels. Both errors can be
detected from the function signature alone. Feeding them back to the model
raised the score to 6/13 exact.

### 2.3 Self-reported confidence is not informative

Every v2 specification was marked `"confidence": "high"`, including the
incorrect ones. This bears on the claim that progressive prompting lets the
model express uncertainty.

### 2.4 Template placeholders are copied literally

With prompt v1, gpt-4o-mini returned `"type": "custom/functional/discard"`,
the template placeholder, for all 13 functions. The v1 parser accepts this
because it only checks that keys exist. Prompt v2 uses an enumerated schema,
and its validator rejects invalid values.

## 3. Limitations

- **Sample size.** 13 functions with one run per configuration (temperature 0)
  is enough to show where errors occur, but not to support statistically
  significant comparisons between prompts or models.
- **Reproducibility.** `gpt-3.5-turbo` is no longer served by OpenRouter, so
  the first-draft run cannot be repeated exactly. Its output is archived in
  `results/output.json`.
- **C expressions.** The remaining v2 errors come from the length and offset
  expressions: an invented helper function (`strnlen` did not compile), a
  helper used for the wrong purpose, an offset computed after the call
  (`strcat`), and in one case clearing the input labels (`bcmp`).
- **Implicit flows.** Like DFSan itself, the approach models only explicit data
  flow.

## 4. Future work

- Repeat the evaluation on more functions (for example the full libc ABI list)
  with several runs per configuration.
- Compare stronger models (gpt-4o, newer releases) under the same prompts.
- Check the C expressions automatically, for example by compiling each wrapper
  and running a small test before accepting the specification.
- Apply the pipeline to a real third-party library that has no existing DFSan
  wrappers.
