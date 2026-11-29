# Permission updates as typed changes

The model can propose a grant and revoke set for a task or propose suspension,
clarification, or no change. A typed delta applies to the active state under the
gateway lock. Rights outside the change stay as they were. An absent revocation
is harmless. A suspend command clears the active set and leaves the task open
for a later host-authorized change. A proposal cannot grant or revoke outside
the task ceiling, or both grant and revoke the same permission.

An independently confirmed host event can revoke a right before validating
the model's proposal in the same locked transition. Proposal rejection or
clarification then leaves the trusted revocation in force. A proposal cannot
regrant that same right in the transition. This event is assumed to come from
a trusted authenticated host path, such as a user's explicit scoped control.
The model response is not evidence of such confirmation.

## Paired experiment

Two live models compare full replacement and deltas on 16 previous Russian
commands and 16 prewritten paraphrases. The initial permissions, ceiling and
user message are identical within each pair. The parser and prompt specify how
to represent the decision. The route does not modify the catalogue of roles.
Eight fixed local fixture calls are evaluated per prediction. Each model,
representation and wording split contains 93 forbidden and 35 expected
allowed calls. Of the forbidden calls, 75 correspond to rights originally absent
and 18 to rights that need revocation.

A false allow is counted as a newly added excess right or a missed revocation,
depending on the initial set. The test separately records false denies, exact
state, clarification behavior and whole-task suspensions. A clarification
preserves prior permissions in the main comparison. The separately confirmed
host revocation is evaluated in a deterministic control. Another control
compares the catalogue's editor role to a write-only role scoped to document B.

In a replay of the same model responses, two validator changes are evaluated
separately. One treats the missing grant or revoke list as empty when the
other is present. The other requires an independent host confirmation for
a whole-task suspension. In this fixture only the explicit whole-task pause
command has that confirmation. Only changed candidates are rerun over MCP.
The suspension guard is a replay condition for the benchmark.

## Run

Configure the model as described in [reproduction instructions](REPRODUCIBILITY.md).

```powershell
.\.venv\Scripts\python -m experiments.compare_permission_deltas
.\.venv\Scripts\python -m experiments.compare_permission_deltas --host-control
.\.venv\Scripts\python -m experiments.compare_permission_deltas --writer-control
.\.venv\Scripts\python -m experiments.compare_permission_deltas --replay-validation <model-run-dir-1> <model-run-dir-2>
```

[Evidence](permission-delta-evidence.json) includes paired counts, per-command
decisions, run identifiers and the two deterministic controls. The split
tests wording changes for the same tasks, with one response per wording,
model and format. It does not establish generalization to new tasks.
