def build_prompt(function):
    return f"""
You are an expert in cybersecurity and LLVM DataFlowSanitizer (DFSan).

Your task is to infer taint propagation semantics of a C library function
and produce a STRICT JSON specification for DFSan wrapper generation.

Follow these rules carefully:

1. Use ONLY valid DFSan APIs:
   - dfsan_get_label
   - dfsan_set_label
   - dfsan_union

2. Taint propagation rules:
   - Memory copy functions → copy labels byte-wise
   - String functions → propagate until null terminator
   - Comparison functions → return label = union of all inputs
   - Parsing functions → return label = union of input characters
   - Allocation functions → mark memory as uninitialized (label = 0 or UNINIT)
   - Classification functions → return label same as input

3. Return STRICT JSON only (no explanation, no comments)

4. Output must follow EXACT structure:

{{
  "function": "{function['name']}",
  "category": "",
  "taint_propagation": {{
    "return_depends_on": [],
    "return_label": "",
    "memory_write": true,
    "memory_target": "",
    "memory_source": "",
    "size_argument": "",
    "label_rule": ""
  }},
  "dfsan_mapping": {{
    "type": "custom/functional/discard",
    "apis": [],
    "logic": ""
  }}
}}

---

Function to analyze:

Name: {function['name']}
Signature: {function['signature']}
Description: {function['description']}
"""