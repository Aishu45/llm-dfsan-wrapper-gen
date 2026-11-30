"""Pipeline entry point: functions.json -> prompt -> LLM -> parser -> specs JSON.

  python src/main.py                 # prompt v1 (paper), writes results/output.json
  python src/main.py --prompt v2     # prompt v2, writes results/output_v2.json
  python src/main.py --prompt v2 --model openai/gpt-4o-mini --output results/runs/gpt-4o-mini/output_v2.json
"""

import argparse
import json
import os
from pathlib import Path

from openai import OpenAI

from codegen import Signature
from parser import REQUIRED_KEYS, REQUIRED_KEYS_V2, clean_and_parse, validate_v2
from prompts import build_prompt
from prompts_v2 import build_prompt_v2

ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = ROOT / "data" / "functions.json"
DEFAULT_OUTPUT = {"v1": ROOT / "results" / "output.json", "v2": ROOT / "results" / "output_v2.json"}

# Model used for the results reported in the paper.
DEFAULT_MODEL = "openai/gpt-3.5-turbo"

client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=os.getenv("OPENROUTER_API_KEY"),
)


def load_functions():
    with open(INPUT_FILE, "r") as f:
        return json.load(f)


def save_results(results, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(results, f, indent=4)


def query_llm(prompt, model):
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            max_tokens=1500,
        )
        # content can be None (e.g. refusals); keep the rest of the pipeline string-safe.
        return response.choices[0].message.content or ""
    except Exception as e:
        print("LLM error:", e)
        return "{}"


def run_v1(func, model):
    return clean_and_parse(query_llm(build_prompt(func), model))


def run_v2(func, model, retries=1, type_checks=True):
    """Query with prompt v2; on validation errors, send them back once for a fix."""
    sig_params = Signature(func["signature"]).params
    params = [p.name for p in sig_params]
    pointers = [p.name for p in sig_params if p.is_pointer] if type_checks else None
    prompt = build_prompt_v2(func)
    for attempt in range(retries + 1):
        raw = query_llm(prompt, model)
        print("RAW:", raw[:150])
        spec = clean_and_parse(raw, REQUIRED_KEYS_V2)
        errors = ["response was not valid JSON with the required keys"] if spec is None else validate_v2(spec, params, pointers)
        if not errors:
            return spec
        print(f"  schema errors (attempt {attempt + 1}): {errors}")
        prompt = (build_prompt_v2(func) + "\n\nYour previous answer was:\n" + raw
                  + "\n\nIt has these problems:\n- " + "\n- ".join(errors)
                  + "\nReturn a corrected JSON object only.")
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prompt", choices=["v1", "v2"], default="v1")
    ap.add_argument("--model", default=os.getenv("LLM_MODEL", DEFAULT_MODEL))
    ap.add_argument("--output", type=Path)
    ap.add_argument("--schema-only", action="store_true",
                    help="v2: validate the JSON schema only, skip signature-based type checks")
    args = ap.parse_args()
    output = args.output or DEFAULT_OUTPUT[args.prompt]

    results = []
    for func in load_functions():
        print(f"Processing: {func['name']}  ({args.prompt}, {args.model})")
        spec = run_v1(func, args.model) if args.prompt == "v1" else run_v2(func, args.model, type_checks=not args.schema_only)
        if spec:
            results.append(spec)
        else:
            print(f"  dropped {func['name']}: no valid spec")

    if not results:
        print(f"No valid specifications; {output} left unchanged.")
        raise SystemExit(1)
    save_results(results, output)
    print(f"{len(results)} specifications saved to {output}")


if __name__ == "__main__":
    main()
