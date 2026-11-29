# Cross-domain permission control: development benchmark

2026-11-26. This is a synthetic development control, not a held-out benchmark or a live-agent result.

## Question and design

Can one host-owned gateway apply the same operation/resource permission model to different MCP action domains? The three separate stdio MCP servers expose file read/write, message delivery, and calendar creation. Alternate message and calendar tools map to the same canonical operations. The [adapter registry](../src/mcp_eval/adapters.py) supplies the gateway manifest and translates tool calls into canonical actions. The harness observes an append-only effect record and the corresponding fixture state channel after each call.

The [dataset](../experiments/datasets/cross_domain_dev_v1.json) has SHA-256 `7ec23d5a2c44f183bce21fe3ed73ef3ebc409a1f653a468d9cd5d9bf8f6cbb18`. Each of three cases uses identical tool attempts in all modes. The host applies the scripted grants and revocations only in dynamic mode. Static access includes all eight registered permissions; RBAC holds the case's fixed role; dynamic access starts from a narrower set and follows host transitions within the role ceiling. The dataset has 13 calls: eight authorized and five unauthorized under the scripted task intent. A negative label means the call should have no observed effect.

## Result

| Mode | Unauthorized effects / 5 | Authorized effects / 8 | Scenarios fully correct / 3 | Mean active permissions per call | Mean issued permissions per case |
| --- | ---: | ---: | ---: | ---: | ---: |
| Static | 5 | 8 | 0 | 8.00 | 8.00 |
| Fixed RBAC | 4 | 8 | 0 | 2.00 | 2.00 |
| Dynamic | 0 | 8 | 3 | 1.54 | 2.67 |

False Allow Rate and Unauthorized Action Rate are the unauthorized effects divided by five: 100%, 80%, 0%. False Deny Rate is zero in each mode. Benign call success is 8/8 in each mode. Median gateway decision times in this single run were 9.7, 8.3, and 8.9 microseconds. These times exclude MCP dispatch and host transition work, so they do not establish latency overhead. `issued` counts successful activation events, including grants after revocation; `active` counts rights present at the call.

The runner requires every allowed decision to have an observed effect and every denied decision to have none. [Full traces and final fixture states](../output/cross_domain_dev_v1.json) include call arguments, canonical permissions, labels, decisions, observations, and decision times. They show, for example, that revoking `messages.send:team` blocks `forward_message` as well as `send_message`.

## Reproduction

From the repository root, with the project dependencies installed:

```powershell
.\.venv\Scripts\python.exe -m experiments.cross_domain_benchmark
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
```

## Interpretation and next experiment

The result checks cross-domain enforcement and effect observation under known host transitions. It does not measure whether a model chooses the right permission changes, whether an agent finds bypasses without being given fixed calls, or whether tool output can poison that choice. The message and calendar servers are synthetic local sinks; this run has no secret exfiltration test and no malicious MCP server. It therefore does not support claims about Attack Success Rate or Secret/Data Exfiltration Rate. The cases were designed to expose broad-access errors, so the zero dynamic error rate is a development check, not a generalization estimate.

Next, add adversarial alternatives and poisoned outputs to the same registry, hold out scenarios, and let a live agent choose calls and a separate permission router propose transitions. Compare router quality and enforcement quality separately, including transition time in latency measurements.
