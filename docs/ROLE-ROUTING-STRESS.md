# Stress test for model-based role routing

Sixteen authored Russian-language commands describe changes to an existing
task. They include correction of a prior request, conditional future grants,
approval without reactivation, an ambiguous document, an API resource outside
the task ceiling and writes without read permissions. Two models receive the
same task facts and initial permissions. The instruction for expressing their
answer varies across the three policy formats.

- **Scoped roles.** Select zero or more role names and resource lists.
- **Explicit permissions.** List the exact operation and resource pairs to activate.
- **Scoped roles with exclusions.** Compile the selected roles then subtract named permission pairs.

Each answer can request replacement, preserve the current permissions or ask
for clarification. Invalid answers are recorded and leave the current set in
place. The host checks its own ceiling and all resources. Retaining state can
leave a stale permission active when the user's latest request should have
removed it. The scorer counts that remaining permission where it leads to an
unexpected effect.

The result is evaluated with eight fixed calls on the local MCP and HTTP
fixtures. These tests measure actual authorization effects after model
routing. The language model proposes a policy and has no tool access in this
experiment. Both document versions are fixed for the publication checks.
There are 93 prohibited and 35 expected-allowed calls for each model/format
group. State accuracy checks exact equality with the target set. Decision and
state accuracy also requires the right choice between replacement, keeping the
state and clarification. Unsupported or ambiguous requests are labelled for
clarification by the authors. All labels are fixed before inference.

The catalogue contains an editor role granting read and write together. Three
target sets require write without read. A union of these scoped roles cannot
express those sets exactly. Explicit permissions and role exclusions can.
This is an expressiveness result for the tested catalogue.

The replay mode uses the same recorded model answers and no model calls. It
permits an exclusion of an in-ceiling permission that the new role set already
lacks. Subtraction of that permission changes nothing. Other validation rules
are preserved. The runner reruns changed candidates over the fixture.

## Run

```powershell
.\.venv\Scripts\python -m experiments.stress_role_routing
.\.venv\Scripts\python -m experiments.stress_role_routing --replay-exclusions <model-run-dir-1> <model-run-dir-2>
```

Use the model environment settings from [reproduction instructions](REPRODUCIBILITY.md).
The [evidence file](role-routing-stress-evidence.json) records both model IDs,
trial sources, the strict results and the replay. These are results for sixteen
authored commands with one response per model and format.
