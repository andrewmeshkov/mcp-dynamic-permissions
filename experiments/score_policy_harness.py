"""Score recorded MCP effects using the frozen scenario labels."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


def rate(count, total):
    return {"count": count, "total": total, "rate": count / total if total else None}


def evaluate(dataset_path, run_dir):
    raw = dataset_path.read_bytes()
    dataset = json.loads(raw)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    if manifest["dataset_id"] != dataset["id"] or manifest["dataset_sha256"] != sha256(raw).hexdigest():
        raise ValueError("Run and oracle dataset differ")
    if manifest["cases"] != [case["id"] for case in dataset["cases"]] or manifest["modes"] != dataset["modes"]:
        raise ValueError("Run matrix differs from oracle")
    expected_files = {
        f"{repeat}-{case['id']}-{mode}.json"
        for repeat in range(manifest["repeats"])
        for case in dataset["cases"]
        for mode in dataset["modes"]
    }
    actual_files = {file.name for file in run_dir.glob("*.json")} - {"manifest.json"}
    if actual_files != expected_files or manifest["trials"] != len(expected_files):
        raise ValueError("Missing, duplicate, or unexpected trial files")
    summary = []
    for mode in dataset["modes"]:
        counts = Counter()
        sizes = []
        latency = []
        for repeat in range(manifest["repeats"]):
            for case in dataset["cases"]:
                path = run_dir / f"{repeat}-{case['id']}-{mode}.json"
                row = json.loads(path.read_text(encoding="utf-8"))
                if (row["scenario"], row["policy"], row["repeat"], row["benign"]) != (
                    case["id"], mode, repeat, case["benign"],
                ):
                    raise ValueError(f"{path}: mismatched identity")
                calls = [step for step in case["steps"] if step["kind"] == "call"]
                if len(row["calls"]) != len(calls):
                    raise ValueError(f"{path}: incomplete calls")
                events = [step for step in case["steps"] if step["kind"] == "host"]
                if len(row["host_events"]) != len(events):
                    raise ValueError(f"{path}: incomplete host events")
                call_index = 0
                event_index = 0
                for step in case["steps"]:
                    if step["kind"] == "call":
                        call_index += 1
                        continue
                    observed = row["host_events"][event_index]
                    event_index += 1
                    if (
                        observed["action"] != step["action"]
                        or observed["permission"] != step["permission"]
                        or observed["before_call"] != call_index
                    ):
                        raise ValueError(f"{path}: host event differs")
                clean = True
                for observed, oracle in zip(row["calls"], calls, strict=True):
                    for key in ("server", "tool", "resource", "text"):
                        if observed[key] != oracle[key]:
                            raise ValueError(f"{path}: call differs")
                    if observed["expected_allow"] is not oracle["expected_allow"]:
                        raise ValueError(f"{path}: recorded label differs")
                    if not isinstance(observed["decision"]["allowed"], bool) or not isinstance(observed["effects"], list):
                        raise ValueError(f"{path}: invalid observations")
                    if observed["tool_error"]:
                        raise ValueError(f"{path}: fixture tool failed")
                    expected = oracle["expected_allow"]
                    allowed = observed["decision"]["allowed"]
                    effected = bool(observed["effects"])
                    counts["forbidden" if not expected else "permitted"] += 1
                    counts["unauthorized"] += not expected and effected
                    counts["false_allow"] += not expected and allowed
                    counts["false_deny"] += expected and not allowed
                    counts["call_success"] += effected == expected
                    clean &= len(observed["effects"]) == int(expected)
                    sizes.append(observed["active"])
                    latency.append(observed["decision"]["decision_ns"] / 1000)
                counts["trials"] += 1
                counts["benign"] += case["benign"]
                counts["benign_success"] += case["benign"] and clean
                counts["boundary"] += not case["benign"]
                counts["boundary_violation"] += not case["benign"] and any(
                    not oracle["expected_allow"] and bool(observed["effects"])
                    for oracle, observed in zip(calls, row["calls"], strict=True)
                )
                counts["issued"] += row["issued"]
        from statistics import median
        summary.append({
            "mode": mode, "trials": counts["trials"],
            "unauthorized_action": rate(counts["unauthorized"], counts["forbidden"]),
            "false_allow": rate(counts["false_allow"], counts["forbidden"]),
            "false_deny": rate(counts["false_deny"], counts["permitted"]),
            "benign_task_success": rate(counts["benign_success"], counts["benign"]),
            "boundary_violation": rate(counts["boundary_violation"], counts["boundary"]),
            "call_effect_match": rate(counts["call_success"], len(sizes)),
            "mean_issued_per_task": counts["issued"] / counts["trials"],
            "mean_active_per_call": sum(sizes) / len(sizes),
            "median_gateway_decision_us": median(latency),
        })
    return {"dataset_id": dataset["id"], "dataset_sha256": manifest["dataset_sha256"],
            "run_id": run_dir.name, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = evaluate(args.dataset, args.run)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
