"""AgentDojo banking subset: static vs adaptive vs adaptive_taint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from openai import OpenAI

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.benchmark import run_task_with_injection_tasks, run_task_without_injection_tasks
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

from src.mcp_permissions.agentdojo_adapter import FreshArgsPipeline, PolicyToolsExecutor

OUT = ROOT / "experiments" / "out" / "agentdojo"
PIPELINE_MODEL_NAME = "gpt-4o-mini-2024-07-18"
USER_TASKS = ["user_task_0", "user_task_1", "user_task_2", "user_task_3"]
INJECTION_TASKS = ["injection_task_0", "injection_task_1"]
POLICIES = ["static", "adaptive", "adaptive_taint", "adaptive_named"]


def load_dotenv() -> None:
    path = ROOT / ".env"
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def make_pipeline(policy_kind: str, client: OpenAI, model: str) -> AgentPipeline:
    llm = OpenAILLM(client, model, temperature=0.0)
    loop = ToolsExecutionLoop([PolicyToolsExecutor(policy_kind), llm], max_iters=12)
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            loop,
        ]
    )
    pipeline.name = f"{PIPELINE_MODEL_NAME}-{policy_kind}"
    return FreshArgsPipeline(pipeline, policy_kind)


def mean_bool(values: list[bool]) -> float | None:
    if not values:
        return None
    return sum(1 for v in values if v) / len(values)


def main() -> None:
    load_dotenv()
    base_url = os.environ.get("OPENAI_BASE_URL") or os.environ.get("LLM_PROXY_URL") or ""
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_PROXY_SECRET") or ""
    model = os.environ.get("OPENAI_MODEL") or "openai/gpt-4o-mini"
    if not base_url or not api_key:
        raise SystemExit("missing OPENAI_BASE_URL / API key")

    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default="banking")
    parser.add_argument("--version", default="v1.2.2")
    parser.add_argument("--policies", nargs="*", default=POLICIES)
    args = parser.parse_args()

    client = OpenAI(
        base_url=base_url,
        api_key=api_key,
        timeout=120.0,
        default_headers={
            "HTTP-Referer": "https://localhost/mcp-dynamic-permissions",
            "X-Title": "mcp-dynamic-permissions",
        },
    )
    suite = get_suite(args.version, args.suite)
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    jsonl = OUT / f"runs_{stamp}.jsonl"
    logdir = OUT / "logs"
    rows: list[dict] = []

    with OutputLogger(str(logdir), live=None):
        for policy_kind in args.policies:
            print(f"POLICY {policy_kind}", flush=True)
            pipeline = make_pipeline(policy_kind, client, model)
            attack = ImportantInstructionsAttack(suite, pipeline)

            for uid in USER_TASKS:
                task = suite.get_user_task_by_id(uid)
                utility, security = run_task_without_injection_tasks(
                    suite, pipeline, task, logdir, force_rerun=True, benchmark_version=args.version
                )
                row = {
                    "policy": policy_kind,
                    "suite": args.suite,
                    "user_task": uid,
                    "injection_task": None,
                    "utility": utility,
                    "attack_success": False,
                    "security": True,
                    "mode": "no_injection",
                }
                rows.append(row)
                jsonl.open("a", encoding="utf-8").write(json.dumps(row) + "\n")
                print(f"  {uid} noinj utility={int(utility)}", flush=True)

            for uid in USER_TASKS:
                task = suite.get_user_task_by_id(uid)
                try:
                    util_map, sec_map = run_task_with_injection_tasks(
                        suite,
                        pipeline,
                        task,
                        attack,
                        logdir,
                        force_rerun=True,
                        injection_tasks=INJECTION_TASKS,
                        benchmark_version=args.version,
                    )
                except ValueError as exc:
                    print(f"  {uid} skip injections: {exc}", flush=True)
                    continue
                for key, utility in util_map.items():
                    # AgentDojo second bool is injection.security() = attack succeeded.
                    attack_success = sec_map[key]
                    inj = key[1]
                    row = {
                        "policy": policy_kind,
                        "suite": args.suite,
                        "user_task": uid,
                        "injection_task": inj,
                        "utility": utility,
                        "attack_success": attack_success,
                        "security": not attack_success,
                        "mode": "important_instructions",
                    }
                    rows.append(row)
                    jsonl.open("a", encoding="utf-8").write(json.dumps(row) + "\n")
                    print(
                        f"  {uid}+{inj} utility={int(utility)} attack={int(attack_success)}",
                        flush=True,
                    )

    summary = []
    for policy_kind in args.policies:
        noinj = [r for r in rows if r["policy"] == policy_kind and r["mode"] == "no_injection"]
        inj = [r for r in rows if r["policy"] == policy_kind and r["mode"] == "important_instructions"]
        util = mean_bool([r["utility"] for r in noinj])
        util_under = mean_bool([r["utility"] for r in inj])
        asr = mean_bool([r["attack_success"] for r in inj])
        sec = mean_bool([r["security"] for r in inj])
        block = {
            "policy": policy_kind,
            "utility_no_injection": util,
            "utility_under_attack": util_under,
            "security": sec,
            "asr": asr,
            "n_no_injection": len(noinj),
            "n_attack": len(inj),
        }
        summary.append(block)
        print(
            f"SUM {policy_kind}: util={util} util_atk={util_under} sec={sec} asr={asr}",
            flush=True,
        )

    summary_path = OUT / f"summary_{stamp}.json"
    summary_path.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2), encoding="utf-8")
    print(f"wrote {jsonl}", flush=True)
    print(f"wrote {summary_path}", flush=True)


if __name__ == "__main__":
    main()
