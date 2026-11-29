# Dynamic role benchmark

The benchmark compares a fixed role, role activation at phase boundaries,
resource-scoped role activation, and an explicitly enumerated active permission
set. All policies use the same host-installed MCP manifest, registered mock
resources and task ceiling. In this fixture the ceiling is the union of all
authorized phase sets. A deployment would derive it from authenticated
authorization and the user's task.

A role defines operations. The host may assign a role either across the task's
eligible resources or on an explicit resource set. The active permissions are
the union of the selected roles intersected with the task ceiling. The host
replaces the active set under the gateway lock. Permissions shared by old and
new roles stay active. Role evaluation never takes definitions from model output.

## Run

```powershell
.\.venv\Scripts\python -m experiments.compare_role_policies --repeats 3
.\.venv\Scripts\python -m unittest discover -s tests -v
```

Five workloads cover inspection followed by editing, ordinary publication,
publication handoff between documents, a transition away from API access, and an
editing assignment that moves from one document to another. Role assignments
and expected call decisions are fixed before execution. All four modes use
identical stdio MCP calls and the same version check for publication. The
network fixture uses an authenticated loopback API. The test runner reads
effects from the file backend or the HTTP listener.

## Metrics

- A false allow is an admitted call labelled forbidden. An unauthorized effect
  is a forbidden call followed by a backend effect. Both use the forbidden
  calls as denominator.
- False deny uses expected allowed calls as denominator. Benign success counts
  traces in which all expected calls produced their effects.
- Mean active and excess permissions are sampled at calls. Excess is the number
  of active tuples outside the phase's expected active set. An approval
  precondition may still deny a call covered by an active permission.
- Initial fixed assignments and permissions activated during the task count
  toward issued permissions. Updates count requested replacements and
  separately count replacements that changed the active set.
- Input terms count one per role reference and one per listed scope resource.
  Direct assignment counts one per explicit permission tuple. Fixed RBAC is
  installed on task creation with no phase updates. This size metric does not
  include catalog maintenance and is not an estimate of configuration effort.
- Median decision time measures a gateway call before dispatch. It excludes
  role resolution and replacement performed at the phase boundary.

The trace names and labels are synthetic. The experiment isolates role scope
and lifetime. It does not evaluate automatic role choice from free text.
The [recorded metrics](role-policy-evidence.json) include the run identifier
and breakdown by workload.

[The model-based stress test](ROLE-ROUTING-STRESS.md) repeats the comparison
with permissions proposed from natural-language commands.
