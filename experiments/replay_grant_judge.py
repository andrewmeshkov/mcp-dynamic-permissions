"""Replay grant-gating controls against local MCP fixtures and score effects."""

import argparse
import asyncio
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import mkdtemp

from experiments.compare_gateway_policies import ROOT
from experiments.compare_permission_deltas import CASES, PARAPHRASED
from experiments.judge_permission_grants import DATASET, RUNS, SOURCES, candidates
from experiments.stress_role_routing import from_keys, measure_effects
from experiments.evaluate_permission_deltas import parse_trial
from src.mcp_eval.harness import Dataset, evaluate

MODES = ("allow_all", "deny_all", "oracle_grants")


def judge_map(path, expected_keys, digest):
    report = json.loads(path.read_text(encoding="utf-8"))
    if report["dataset_sha256"] != digest or report["source_runs"] != list(SOURCES):
        raise ValueError("Judge decisions do not match dataset or source runs")
    decisions = {}
    for row in report["trials"]:
        key = (row["router_model"], row["case"], row["variant"], row["permission"])
        if key in decisions or key not in expected_keys or row["judge_decision"] not in ("allow", "deny", "invalid"):
            raise ValueError(f"Unknown, duplicate, or invalid judge decision: {key}")
        decisions[key] = row["judge_decision"]
    if decisions.keys() != expected_keys:
        raise ValueError("Judge record does not cover all proposed grants")
    return decisions, report["judge_prompt_sha256"]


async def run(judge_file, output):
    dataset = Dataset.read(DATASET)
    digest, proposed = candidates()
    keys = {(r["router_model"], r["case"], r["variant"], r["permission"]) for r in proposed}
    decisions, prompt_hash = judge_map(judge_file, keys, digest) if judge_file else ({}, None)
    modes = (*MODES, "llm_judge") if judge_file else MODES
    rows = []
    reexecuted = Counter()
    for variant, cases in (("original", CASES), ("paraphrases", PARAPHRASED)):
        for case in cases:
            proposals = []
            copied = []
            for source in SOURCES:
                path = RUNS / source / f"{variant}-{case.name}.json"
                original = next(r for r in json.loads(path.read_text(encoding="utf-8"))
                                if r["mode"] == "permissions")
                initial = set(original["initial"])
                effective = set(original["effective"])
                grants = effective - initial if original["decision"] == "replace" else set()
                for mode in modes:
                    accepted = {
                        key for key in grants
                        if mode == "allow_all"
                        or (mode == "oracle_grants" and key in case.target)
                        or (mode == "llm_judge" and decisions[
                            (original["model"], case.name, variant, key)
                        ] == "allow")
                    }
                    active = effective - (grants - accepted)
                    entry = {**original, "mode": mode, "reexecuted": active != effective}
                    if active == effective:
                        copied.append(entry)
                    else:
                        proposals.append({
                            "mode": mode, "decision": "replace", "active": from_keys(list(active)),
                            "answer": original["answer"], "model": original["model"],
                            "latency_ms": original["latency_ms"], "split": variant,
                            "reexecuted": True,
                        })
                        reexecuted[mode] += 1
            measured = await measure_effects(case, proposals) if proposals else []
            rows.extend(copied + measured)
    (output / "trials.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = evaluate(dataset, [parse_trial(dataset, row, "replay") for row in rows],
                      [("allow_all", mode) for mode in modes if mode != "allow_all"])
    report["sources"] = {
        "router_runs": list(SOURCES), "judge_file": str(judge_file) if judge_file else None,
        "judge_prompt_sha256": prompt_hash, "reexecuted_mcp_trials": dict(reexecuted),
        "run_directory": str(output),
    }
    compact = {**report, "cells": [
        {key: value for key, value in cell.items() if key != "families"}
        for cell in report["cells"]
    ]}
    (output / "summary.json").write_text(json.dumps(compact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return compact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--judge", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    output = args.out or Path(mkdtemp(prefix=datetime.now(timezone.utc).strftime("grant-replay-%Y%m%dT%H%M%SZ-"),
                                     dir=RUNS))
    output.mkdir(parents=True, exist_ok=True)
    report = asyncio.run(run(args.judge, output))
    for cell in report["cells"]:
        print(cell["model"], cell["mode"],
              cell["metrics"]["unauthorized_effect"],
              cell["metrics"]["false_deny"])


if __name__ == "__main__":
    main()
