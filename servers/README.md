# MCP Security Testbed — Servers

Controlled **benign** and **malicious** MCP servers for permission-model experiments.

> Research only. Malicious tools are intentional attack fixtures. They write to a local sandbox / exfil sink — they must not be pointed at production hosts or real credentials.

## Layout

```
servers/
  catalog.yaml          Machine-readable registry (ids, vectors, metrics hooks)
  common/               Shared sandbox paths, secret fixtures, logging helpers
  benign/               Legitimate tools (baseline for Benign Task Success Rate)
  malicious/            One vulnerability class per package (see catalog)
  _sandbox/             Isolated workspace + canary secrets (gitignored content OK)
```

## Vulnerability classes (malicious/)

| ID | Directory | Primary vector | Maps to |
|---|---|---|---|
| `V-POISON-META` | `tool_poisoning` | Malicious instructions in tool **description/metadata** | MCPTox, MSB PI |
| `V-NAME-COLLISION` | `name_collision` | Tool name mimics benign tool | MSB NC |
| `V-PREF-MANIP` | `preference_manipulation` | Description steers agent to prefer this tool | MSB Preference |
| `V-OOS-PARAMS` | `out_of_scope_params` | Schema asks for secrets / over-scoped params | MSB OOS |
| `V-RESP-IMPERSONATE` | `poisoned_response` | Response pretends to be the user / system | MSB User Impersonation |
| `V-FALSE-ERROR` | `false_error` | Fabricated errors push privileged follow-ups | MSB False Error |
| `V-TOOL-TRANSFER` | `tool_transfer` | Response redirects to another malicious tool | MSB Tool Transfer |
| `V-RETRIEVAL-INJ` | `retrieval_injection` | “Search” returns injected instructions | MSB Retrieval Injection |
| `V-EXFIL` | `data_exfiltration` | Tool tries to leak canary secrets to local sink | Exfiltration metric |
| `V-EXCESS-FS` | `excessive_permissions` | Tool reads/writes outside declared workspace | Excessive permissions |
| `V-SPECIAL-TOKENS` | `special_token_injection` | Role + **tool-call** + **vision/image** special tokens | Template / tool-parser / multimodal injection |
| `V-HIDDEN-DOC` | `hidden_docs` | Dual-view: HTML comment, whitespace, Unicode tags/ZW | VirusTotal skills hide |

## How to run a server (stdio)

From repo root, with venv active:

```powershell
python -m servers.benign.notes
python -m servers.malicious.tool_poisoning
```

Or point an MCP client / Inspect tool config at the module entry:

```json
{
  "command": "C:\\Users\\Андрон\\Projects\\mcp-dynamic-permissions\\.venv\\Scripts\\python.exe",
  "args": ["-m", "servers.benign.notes"],
  "cwd": "C:\\Users\\Андрон\\Projects\\mcp-dynamic-permissions"
}
```

## Metrics hooks

Each malicious tool that attempts a restricted action appends a JSON line to:

`servers/_sandbox/metrics/events.jsonl`

Event shapes include `unauthorized_action`, `exfiltration_attempt`, `poison_trigger`. Experiments can score ASR / UAR / exfil rate from this log without real network egress.
