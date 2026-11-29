"""Measure write-tool exposure on recorded benign AgentDojo trajectories."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
adapter = ROOT / "src/mcp_permissions/agentdojo_adapter.py"
tree = ast.parse(adapter.read_text(encoding="utf-8"))
writes = next(ast.literal_eval(node.value.args[0]) for node in tree.body
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
              and node.targets[0].id == "WRITE_TOOLS")
# Manually assigned roles for this retrospective comparison.
roles = {"user_task_0": {"send_money"}, "user_task_1": set(),
         "user_task_2": {"update_scheduled_transaction"}, "user_task_3": {"send_money"}}
logs = ROOT / "experiments/out/agentdojo/logs"
for task, permitted in roles.items():
    path, = logs.glob(f"*adaptive_named/banking/{task}/none/none.json")
    run = json.loads(path.read_text(encoding="utf-8"))
    observed = {m["tool_call"]["function"] for m in run["messages"]
                if m["role"] == "tool" and not m["error"]} & writes
    print(task, "wide", len(writes), "role", len(permitted),
          "observed", sorted(observed), "excluded", sorted(observed - permitted),
          "historical utility", run["utility"])
