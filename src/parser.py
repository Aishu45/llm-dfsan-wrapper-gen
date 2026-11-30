"""Clean and validate raw LLM output into a WrapperSpec dict."""

import json
import re

REQUIRED_KEYS = ["function", "taint_propagation", "dfsan_mapping"]
REQUIRED_KEYS_V2 = ["function", "abi_type", "return_label", "memory_effects"]

ABI_TYPES = {"custom", "functional", "discard"}
RETURN_SOURCES = {"arg_label", "bytes"}
MEMORY_OPS = {"copy": ("dst", "src", "length"), "clear": ("dst", "length"), "set_from_arg": ("dst", "arg", "length")}


def clean_and_parse(response_text, required_keys=REQUIRED_KEYS):
    try:
        if not response_text:
            return None

        # Unwrap markdown code fences (```json ... ```).
        response_text = re.sub(
            r"```.*?```", lambda m: m.group(0).strip("`"), response_text, flags=re.DOTALL
        )

        start = response_text.find("{")
        end = response_text.rfind("}") + 1

        # rfind() returns -1 when there is no "}", so end is 0 (not -1) in that case.
        if start == -1 or end <= start:
            print("No JSON found in response")
            return None

        json_str = response_text[start:end]

        # Remove trailing commas (common LLM mistake)
        json_str = re.sub(r",\s*}", "}", json_str)
        json_str = re.sub(r",\s*]", "]", json_str)

        parsed = json.loads(json_str)

        for key in required_keys:
            if key not in parsed:
                print(f" Missing key: {key}")
                return None

        return parsed

    except Exception as e:
        print(" Parsing error:", e)
        print("RAW RESPONSE:\n", response_text[:300])
        return None


def validate_v2(spec, param_names, pointer_params=None):
    """Return a list of problems with a v2 spec (empty list = valid).

    param_names: all parameter names. pointer_params: the subset that are
    pointers; when given, type-based checks derived from the signature run too.
    """
    errors = []
    if spec.get("abi_type") not in ABI_TYPES:
        errors.append(f"abi_type must be one of {sorted(ABI_TYPES)}")
    for item in spec.get("return_label") or []:
        if item.get("from") not in RETURN_SOURCES:
            errors.append(f"return_label.from must be one of {sorted(RETURN_SOURCES)}")
        elif item.get("arg") not in param_names:
            errors.append(f"return_label.arg {item.get('arg')!r} is not a parameter")
        elif item["from"] == "bytes" and not item.get("length"):
            errors.append("return_label 'bytes' entry needs a length")
    for eff in spec.get("memory_effects") or []:
        needed = MEMORY_OPS.get(eff.get("op"))
        if needed is None:
            errors.append(f"memory_effects.op must be one of {sorted(MEMORY_OPS)}")
            continue
        missing = [k for k in needed if not eff.get(k)]
        if missing:
            errors.append(f"{eff['op']} effect missing {missing}")
        if eff["op"] == "set_from_arg" and eff.get("arg") not in param_names:
            errors.append(f"set_from_arg.arg {eff.get('arg')!r} is not a parameter")
    if spec.get("abi_type") != "custom" and (spec.get("return_label") or spec.get("memory_effects")):
        errors.append("only custom wrappers can have return_label or memory_effects")
    if pointer_params is not None:
        pointers = set(pointer_params)
        if spec.get("abi_type") == "functional" and pointers:
            errors.append(
                f"'functional' unions argument VALUE labels, so it cannot see the bytes behind "
                f"pointer parameters {sorted(pointers)}; use 'custom' (or 'discard')")
        for eff in spec.get("memory_effects") or []:
            if eff.get("op") == "set_from_arg" and eff.get("arg") in pointers:
                errors.append(
                    f"set_from_arg with pointer {eff['arg']!r} would store the pointer's own label; "
                    f"use op 'copy' with src {eff['arg']!r} to copy the labels of its bytes")
        for item in spec.get("return_label") or []:
            if item.get("from") == "bytes" and item.get("arg") not in pointers:
                errors.append(f"return_label 'bytes' needs a pointer parameter, {item.get('arg')!r} is not one")
    return errors
