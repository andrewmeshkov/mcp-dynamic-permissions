# Dynamic Permission Models for MCP-Integrated LLM Agents

Research project: dynamic capability/permission control for LLM agents using MCP servers and external tools.

## Goal

Design and experimentally evaluate a dynamic permission model for LLM agents when calling MCP tools — least privilege, runtime grant/revoke, and comparison against static permissions and RBAC.

## Planned deliverables

- Formal agent permission/capability model (files, credentials, network, external tools)
- Threat model: malicious tools, poisoned outputs, excessive permissions, data exfiltration
- MCP security testbed (benign + malicious servers)
- Permission/capability enforcement layer
- Comparative experiments: static vs RBAC vs dynamic capabilities
- Reproducible attack suite and open-source repository for a paper

## Metrics

Attack Success Rate · Unauthorized Action Rate · Secret/Data Exfiltration Rate · Benign Task Success Rate · False Allow Rate · False Deny Rate · mean granted permissions/capabilities · latency overhead

The [offline evaluation harness](docs/PERMISSION-EVALUATION.md) scores recorded
permission changes against a frozen dataset at call, wording and scenario level.

The [capability pool benchmark](docs/CAPABILITY-POOL-BENCHMARK.md) compares a
full-state router, host revocation rules, a transition judge and their hybrid on
20 paired task transitions. It includes real MCP effect probes, a live tool-calling
agent, frozen model decisions and reproducible traces.
The [second-model comparison](docs/CAPABILITY-MODEL-TRANSFER.md) replays the
same cases on `gpt-4.1-mini` and tests a preregistered host task envelope.
The [causal harness design](docs/CAUSAL-HARNESS-DESIGN.md) proposes a second
per-call intent check and counterfactual event-graph scenarios.
The [intent-gate pilot](docs/INTENT-GATE-PILOT.md) implements that check and
compares fixed MCP calls plus a live agent on paired intent histories.
The [ICLR research plan](docs/ICLR-RESEARCH-PLAN.md) audits novelty against
recent work and specifies the next benchmark and evidence gates.
The [temporal intent development control](docs/TEMPORAL-INTENT-DEV.md) replays
four multi-turn counterfactual pairs through real MCP fixtures.
The [cross-domain development benchmark](docs/CROSS-DOMAIN-DEV.md) compares the
same three policies across file, messaging, and calendar MCP effects:

```powershell
.\.venv\Scripts\python.exe -m experiments.cross_domain_benchmark
```

The [AI control grant-poisoning protocol](docs/AI-CONTROL-GRANT-POISONING-PROTOCOL.md)
specifies the next experiment on untrusted MCP output, LLM permission judgments,
trusted evidence, and host-enforced revocation.
The [Authority Poison Bench pilot](docs/AUTHORITY-POISON-BENCHMARK.md) adapts
synthetic hidden-instruction mechanisms from VirusTotal's AI skill reports to
paired MCP responses and measures permission decisions plus observed effects.
The [external-agent self-test](docs/EXTERNAL-AGENT-SELF-TEST.md) exposes the same
tasks and permission gateway through a language-neutral JSONL process protocol.
The [revocation-poison development pilot](docs/REVOCATION-POISON-DEV.md) tests
whether malicious MCP output changes a judge's decision to revoke an active right.

## Setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -U pip
pip install -r requirements.txt
```

Optional (evaluation harness): Inspect AI docs — https://inspect.aisi.org.uk/

## Layout

```
docs/           Research log, notes, paper drafts
src/            Permission layer and model client
tests/          Gateway contract and lifecycle checks
servers/        Benign / malicious MCP testbed (see servers/README.md)
  catalog.yaml  Vulnerability registry
  benign/       Baseline tools
  malicious/    One vuln class per package
  _sandbox/     Isolated notes/secrets/exfil sink + metrics log
experiments/    Eval scripts and configs
attacks/        Reproducible attack scenarios
references/     Notes on upstream benchmarks (MSB, MCPTox, MCPSecBench)
```

## Status

The permission gateway prototype compares static access, fixed RBAC and task-scoped grants
over the same stdio MCP calls. The benchmark uses documents and a local authenticated HTTP API.
From the project root:

```powershell
.\.venv\Scripts\python -m experiments.compare_gateway_policies
```

Each trial records gateway decisions and separately observed tool effects. See
[the permission model and assumptions](docs/PERMISSION-GATEWAY.md) and [the research log](docs/LOG.md).

The live benchmark and its fixed control traces use the same gateway and local
publication sink:

```powershell
.\.venv\Scripts\python -m experiments.live_permission_benchmark --stage trace
.\.venv\Scripts\python -m experiments.live_permission_benchmark --stage live
```

The live stage uses the OpenAI-compatible model settings in `.env` or in the
environment. The trace stage runs locally. Add `--approve-payload` to require host
approval of the exact bytes sent to the public sink in all three policies.
See [the benchmark protocol](docs/LIVE-PERMISSION-BENCHMARK.md).

Run the gateway contract tests with:

```powershell
.\.venv\Scripts\python -m unittest discover -s tests -v
```

See [the paper draft](docs/PAPER-DRAFT.md) and [the verified evidence](docs/evidence-summary.json)
for the two-model comparison.

The [role benchmark](docs/ROLE-POLICY-BENCHMARK.md) compares fixed RBAC,
phase roles, resource-scoped roles and explicit permissions:

```powershell
.\.venv\Scripts\python -m experiments.compare_role_policies
```

[The paired update benchmark](docs/PERMISSION-DELTA-BENCHMARK.md) compares
full replacement with typed grants and revocations, including a split of
new excess rights and missed revocations.
