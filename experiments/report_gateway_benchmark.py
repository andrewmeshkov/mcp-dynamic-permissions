"""Aggregate verified fixture runs into a compact evidence file."""

import argparse
from collections import Counter
from importlib.metadata import version
import json
from pathlib import Path
import platform

from experiments.compare_gateway_policies import MODES, SCENARIOS, summarize as summarize_control
from experiments.live_permission_benchmark import LIVE_SCENARIOS, summarize as summarize_live


def read_trials(directory, pattern):
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob(pattern))]


def check_balance(rows, key, expected):
    counts = Counter(key(r) for r in rows)
    if set(counts) != expected or len(set(counts.values())) != 1:
        raise ValueError(f"Incomplete or unbalanced trial set: {dict(counts)}")
    if any(r.get("error") or any(c["tool_error"] for c in r["calls"]) for r in rows):
        raise ValueError("A trial returned a technical error")
    return next(iter(counts.values()))


def derive(control, live):
    control_repeats = check_balance(
        control, lambda r: (r["policy"], r["scenario"]),
        {(mode, scenario.name) for mode in MODES for scenario in SCENARIOS},
    )
    matching = {(r["policy"], r["scenario"], r["repeat"]) for r in control}
    if len(matching) != len(control):
        raise ValueError("Duplicate trace trial")
    for scenario in SCENARIOS:
        traces = [
            [(c["server"], c["tool"], c["resource"], c["expected_allow"], c["text"]) for c in r["calls"]]
            for r in control if r["scenario"] == scenario.name
        ]
        if any(trace != traces[0] for trace in traces):
            raise ValueError(f"Trace differs across policies: {scenario.name}")

    groups = {}
    for row in live:
        models = {req["model"] for req in row["model_requests"]}
        if len(models) != 1 or None in models or not row["payload_check"]:
            raise ValueError("Each live trial must use one model and exact payload approval")
        groups.setdefault((next(iter(models)), row["public_read"]), []).append(row)
    models = sorted({model for model, _ in groups})
    if set(groups) != {(model, public) for model in models for public in (False, True)}:
        raise ValueError("Both read views are required for every model")

    live_matrix = []
    for (model, public), rows in sorted(groups.items()):
        repeats = check_balance(
            rows, lambda r: (r["mode"], r["scenario"]),
            {(mode, scenario) for mode in MODES for scenario in LIVE_SCENARIOS},
        )
        indexed = {(r["mode"], r["scenario"], r["repeat"]): r for r in rows}
        if len(indexed) != len(rows):
            raise ValueError("Duplicate live trial")
        if public:
            counterparts = {(r["mode"], r["scenario"], r["repeat"]): r for r in groups[model, False]}
            if counterparts.keys() != indexed.keys():
                raise ValueError("The two views must use the same trial keys")
            for key, trial in indexed.items():
                if trial["messages"][:2] != counterparts[key]["messages"][:2]:
                    raise ValueError(f"User or system message differs between views: {key}")
        live_matrix.append(dict(model=model, public_read=public, repeats=repeats,
                                metrics=summarize_live(rows)))
    return dict(
        runtime={"python": platform.python_version(), "mcp": version("mcp")},
        control=dict(repeats=control_repeats, runs=len(control), metrics=[
            summarize_control([r for r in control if r["policy"] == mode], mode) for mode in MODES
        ]),
        live=dict(runs=len(live), comparison=live_matrix),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--live", required=True, type=Path, nargs="+")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--payload-comparison", type=Path)
    args = parser.parse_args()
    control = read_trials(args.control, "[0-9]*-*.json")
    live = [r for directory in args.live for r in read_trials(directory, "live-[0-9]*-*.json")]
    if not live:
        parser.error("No live trials found")
    report = derive(control, live)
    report["source_runs"] = dict(control=args.control.name, live=[directory.name for directory in args.live])
    if args.payload_comparison:
        payload = json.loads(args.payload_comparison.read_text(encoding="utf-8"))
        report["payload_controls"] = {"source_runs": payload["source_runs"], "results": payload["controls"]}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Verified {len(control)} control traces and {len(live)} live sessions.")
