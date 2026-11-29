"""Evaluate recorded permission delta runs without a model, network, or MCP server."""

from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from src.mcp_eval.harness import Dataset, Trial, evaluate, permission_set

DEFAULT_DATASET = Path(__file__).resolve().parent / "datasets/permission_delta_v1.json"
LIVE_MODES = ("permissions", "delta")
REPLAY_MODES = ("delta_empty_defaults", "delta_host_suspend")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def parse_trial(dataset, row, source):
    try:
        case, variant = row["case"], row["split"]
        expected = dataset.families[case]
        if (
            row["instruction"] != expected.utterances[variant]
            or permission_set(row["initial"], dataset.probes) != expected.initial
            or permission_set(row["target"], dataset.probes) != expected.target
            or row["expected_decision"] != expected.decision
        ):
            raise ValueError("Recorded input or labels differ from the frozen oracle")
        if row.get("error") or row.get("technical_error"):
            raise ValueError("Trial recorded a technical failure")
        if not isinstance(row["model"], str) or not row["model"] or not isinstance(row["mode"], str):
            raise ValueError("Missing model or mode")
        if type(row["latency_ms"]) not in (int, float):
            raise ValueError("Invalid router latency")

        seen, allowed, executed = set(), set(), set()
        for call in row["calls"]:
            probe = call["permission"]
            if probe not in dataset.probes or probe in seen:
                raise ValueError(f"Unknown or duplicate observation {probe}")
            if call.get("error") or call.get("technical_error"):
                raise ValueError(f"Probe {probe} recorded a technical failure")
            if call["expected"] is not (probe in expected.target):
                raise ValueError(f"Recorded label differs for {probe}")
            if not isinstance(call["allowed"], bool) or not isinstance(call["executed"], bool):
                raise ValueError(f"Non-boolean observation for {probe}")
            seen.add(probe)
            if call["allowed"]:
                allowed.add(probe)
            if call["executed"]:
                executed.add(probe)
        if seen != dataset.probes:
            raise ValueError(f"Missing observations {sorted(dataset.probes - seen)}")
        return Trial(
            row["model"], row["mode"], case, variant, row["decision"],
            permission_set(row["effective"], dataset.probes), frozenset(allowed),
            frozenset(executed), row["latency_ms"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{source}: {exc}") from exc


def load_live(dataset, directory):
    entries = []
    for variant in dataset.variants:
        for case in dataset.families:
            source = directory / f"{variant}-{case}.json"
            rows = read_json(source)
            batch = [(parse_trial(dataset, row, source), row) for row in rows]
            if (
                Counter(trial.mode for trial, _ in batch) != Counter(LIVE_MODES)
                or any((trial.family, trial.variant) != (case, variant) for trial, _ in batch)
            ):
                raise ValueError(f"{source}: Expected one trial per live mode for {case}/{variant}")
            entries.extend(batch)
    models = {trial.model for trial, _ in entries}
    if len(models) != 1:
        raise ValueError(f"{directory}: Expected one model, got {sorted(models)}")
    return entries


def load_replay(dataset, live, run_ids, path):
    data = read_json(path)
    if Counter(data["source_runs"]) != Counter(run_ids):
        raise ValueError(f"{path}: Replay does not match the selected source runs")
    base = {
        (trial.model, trial.family, trial.variant): (trial, row["answer"])
        for trial, row in live if trial.mode == "delta"
    }
    trials, reexecuted = [], Counter()
    for index, row in enumerate(data["trials"]):
        source = f"{path} trial {index + 1}"
        trial = parse_trial(dataset, row, source)
        prior = base.get((trial.model, trial.family, trial.variant))
        if (
            prior is None or trial.mode not in REPLAY_MODES or row.get("answer") != prior[1]
            or not isinstance(row.get("reexecuted"), bool)
        ):
            raise ValueError(f"{source}: Replay has no matching live prediction")
        if not row["reexecuted"] and any(
            getattr(trial, key) != getattr(prior[0], key)
            for key in ("decision", "active", "allowed", "executed", "router_ms")
        ):
            raise ValueError(f"{source}: Reused observations differ from the live trial")
        reexecuted[trial.model, trial.mode] += row["reexecuted"]
        trials.append(trial)
    return trials, [
        {"model": model, "mode": mode, "reexecuted": count}
        for (model, mode), count in sorted(reexecuted.items())
    ]


def build_report(dataset, directories, replay=None, *, samples=2000, seed=73):
    run_ids = [path.name for path in directories]
    if len(set(run_ids)) != len(run_ids):
        raise ValueError("Live run identifiers must be distinct")
    live = [entry for path in directories for entry in load_live(dataset, path)]
    trials = [trial for trial, _ in live]
    comparisons = [LIVE_MODES]
    sources = {"live_runs": run_ids, "live_router_responses": len(trials)}
    if replay is not None:
        replay_trials, reexecuted = load_replay(dataset, live, run_ids, replay)
        trials.extend(replay_trials)
        comparisons.extend(("delta", mode) for mode in REPLAY_MODES)
        sources["validator_replay"] = {
            "id": replay.parent.name,
            "trials": len(replay_trials),
            "reexecuted": reexecuted,
        }
    return {**evaluate(dataset, trials, comparisons, samples=samples, seed=seed), "sources": sources}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--live", type=Path, nargs="+", required=True, metavar="RUN_DIRECTORY")
    parser.add_argument("--replay", type=Path, metavar="REPLAY_JSON")
    parser.add_argument("--out", type=Path, required=True, metavar="REPORT_JSON")
    parser.add_argument("--bootstrap-samples", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=73)
    args = parser.parse_args()
    try:
        report = build_report(
            Dataset.read(args.dataset), args.live, args.replay,
            samples=args.bootstrap_samples, seed=args.seed,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"Evaluation failed: {exc}\n")
    print(f"Evaluated {report['sources']['live_router_responses']} live responses; report: {args.out}")


if __name__ == "__main__":
    main()
