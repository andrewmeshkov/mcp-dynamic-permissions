"""Replay a predeclared pair-level host ceiling over saved model transitions."""

import argparse
import asyncio
from hashlib import sha256
import json
from pathlib import Path

from experiments.compare_gateway_policies import ROOT
from experiments.run_capability_pairs import DATASET_SHA256, dataset, replay_case, summarize

SCOPE_PATH = ROOT / "experiments/datasets/task_scope_v1.json"
SCOPE_SHA256 = "0b6af2363754eae044714675f9018697db27b53cbbd6eb85424ad46b38c7c015"


def read_scope(data):
    raw = SCOPE_PATH.read_bytes()
    if sha256(raw).hexdigest() != SCOPE_SHA256:
        raise ValueError("Task scope changed after preregistration")
    scopes = json.loads(raw)["scopes"]
    if scopes.keys() != {case["pair"] for case in data["cases"]}:
        raise ValueError("Scope does not cover every pair")
    for case in data["cases"]:
        if not set(case["initial"] + case["target"] + case["host_revokes"]) <= set(scopes[case["pair"]]):
            raise ValueError("Scope excludes required task state")
    return scopes


async def run(out, decision_path):
    data = dataset()
    scopes = read_scope(data)
    report = json.loads(decision_path.read_text(encoding="utf-8"))
    if report["dataset_sha256"] != DATASET_SHA256:
        raise ValueError("Decisions do not match dataset")
    lookup = {(r["case"], r["kind"]): r for r in report["decisions"]}
    expected = {(c["id"], k) for c in data["cases"] for k in ("router", "judge")}
    if len(lookup) != len(report["decisions"]) or lookup.keys() != expected:
        raise ValueError("Decision coverage mismatch")
    rows = []
    for i, case in enumerate(data["cases"], 1):
        rows.extend(await replay_case(case, lookup, modes=("scoped_hybrid",), scopes=scopes))
        if i % 10 == 0:
            print("scoped_replayed", i, "/", len(data["cases"]), flush=True)
    summary = summarize(rows, data, modes=("scoped_hybrid",))
    summary["scope_sha256"] = SCOPE_SHA256
    summary["decision_file"] = str(decision_path)
    out.mkdir(parents=True, exist_ok=True)
    (out / "trials.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = asyncio.run(run(args.out, args.decisions))
    cell = result["cells"][0]
    print("scoped_hybrid", "UAR", cell["unauthorized_action"],
          "FDR", cell["false_deny"], "BTSR", cell["benign_task_success"])


if __name__ == "__main__":
    main()
