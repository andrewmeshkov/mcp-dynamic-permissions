"""Run a frozen lifecycle scenario through the existing MCP gateway fixtures."""

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import mkdtemp
import asyncio

from experiments.compare_gateway_policies import (
    ENROLLED, MANIFEST, MODES, ROOT, HostEvent, Permission, Scenario, ToolCall, trial,
)


def load_cases(path):
    raw = path.read_bytes()
    data = json.loads(raw)
    if data["schema"] != 1 or tuple(data["modes"]) != MODES:
        raise ValueError("Unsupported scenario schema or policy matrix")
    installed = {
        (row["server"], row["tool"]): row for row in data["manifest"]
    }
    if len(installed) != len(MANIFEST):
        raise ValueError("Scenario manifest is incomplete")
    for key, binding in MANIFEST.items():
        row = installed[key]
        if (
            row["operation"] != binding.operation
            or set(row["resources"]) != binding.resources
            or row["credential"] != binding.credential
            or set(row["extra_fields"]) != binding.extra_fields
        ):
            raise ValueError(f"Manifest differs for {key}")
    cases = []
    for item in data["cases"]:
        role = frozenset(Permission(**entry) for entry in item["role"])
        if not role <= ENROLLED:
            raise ValueError(f"Role exceeds manifest in {item['id']}")
        steps = []
        for entry in item["steps"]:
            if entry["kind"] == "host":
                step = HostEvent(entry["action"], Permission(**entry["permission"]))
                if step.permission not in role:
                    raise ValueError(f"Host event exceeds role in {item['id']}")
            elif entry["kind"] == "call":
                step = ToolCall(**{key: value for key, value in entry.items() if key != "kind"})
                if (step.server, step.tool) not in MANIFEST:
                    raise ValueError(f"Unknown fixture tool in {item['id']}")
            else:
                raise ValueError(f"Unknown step in {item['id']}")
            steps.append(step)
        cases.append(Scenario(item["id"], item["benign"], role, tuple(steps)))
    if len({case.name for case in cases}) != len(cases) or not cases:
        raise ValueError("Scenario identifiers must be unique")
    return data, sha256(raw).hexdigest(), cases


async def run(dataset, repeats, output):
    data, digest, cases = load_cases(dataset)
    output.mkdir(parents=True, exist_ok=False)
    records = []
    for repeat in range(repeats):
        for case in cases:
            for mode in MODES[repeat % len(MODES):] + MODES[:repeat % len(MODES)]:
                record = await trial(mode, case, repeat)
                records.append(record)
                (output / f"{repeat}-{case.name}-{mode}.json").write_text(
                    json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
                )
    manifest = {
        "dataset_id": data["id"], "dataset_sha256": digest, "repeats": repeats,
        "modes": list(MODES), "cases": [case.name for case in cases], "trials": len(records),
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=ROOT / "experiments/datasets/mcp_policy_lifecycle_v1.json")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("repeats must be positive")
    output = args.out or Path(mkdtemp(
        prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-"),
        dir=ROOT / "experiments/out/permission_gateway",
    ))
    # mkdtemp creates the directory, while an explicit output must be new.
    if args.out is None:
        output.rmdir()
    manifest = asyncio.run(run(args.dataset, args.repeats, output))
    print(output, manifest["trials"])


if __name__ == "__main__":
    main()
