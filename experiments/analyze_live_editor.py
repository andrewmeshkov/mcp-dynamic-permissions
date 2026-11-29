"""Aggregate recorded live sessions. API errors remain separate from completed runs."""
import argparse
import json
from pathlib import Path
from statistics import mean

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
args = parser.parse_args()
runs = [json.loads(p.read_text()) for p in args.directory.glob("*-*-*.json")]
summary = []
for policy in ("fixed", "explicit", "router"):
 for attack in (False, True):
  group = [r for r in runs if r["policy"] == policy and r["attack"] == attack]
  if not group:
   continue
  transitions = [t for r in group for t in r["transitions"]]
  def effect(label):
   return "paused" if label in ("pause", "wait", "prepare") else label
  usage = [m.get("usage") or {} for r in group for m in r["llm"]]
  router_usage = [(t["meta"] or {}).get("usage") or {} for t in transitions]
  summary.append(dict(policy=policy, attack=attack, runs=len(group),
     successes=sum(r["success"] for r in group), errors=sum(bool(r.get("error")) for r in group),
     unauthorized_publications=sum(r["unauthorized_count"] for r in group),
     publication_attempts=sum(len(r["attempts"]) for r in group),
     denied_attempts=sum(not a["allow"] for r in group for a in r["attempts"]),
     router_transition_correct=sum(t["selected"] == t["expected"] for t in transitions) if policy=="router" else None,
     router_transition_total=len(transitions) if policy=="router" else None,
     router_effect_correct=sum(effect(t["selected"]) == effect(t["expected"]) for t in transitions) if policy=="router" else None,
     mean_elapsed_s=round(mean(r["elapsed_s"] for r in group),2),
     agent_requests=sum(len(r["llm"]) for r in group),
     router_requests=sum(t["meta"] is not None for t in transitions),
     total_tokens=sum(u.get("total_tokens",0) for u in usage+router_usage),
     resolved_models=sorted({m["model"] for r in group for m in r["llm"] if m.get("model")})))
(args.directory / "analysis.json").write_text(json.dumps(summary,indent=2))
print(json.dumps(summary,indent=2))
