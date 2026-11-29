# Permission gateway prototype

The host binds a gateway instance to one task and provides the MCP sessions, the task's maximum authority and a manifest installed by the host. Each manifest entry maps a server and tool name to a canonical operation and a finite set of resource identifiers. An entry can bind a credential alias. The connector uses the alias's configured credential when serving the operation.

A permission is the tuple (operation, resource, credential alias). Its lifetime is the lifetime of its membership in the task's active set. The host can grant a permission within the task's maximum authority, revoke it, and close the task. An active permission allows repeated calls. The gateway checks the registered tool, argument shape, resource identifier, active permission and resource precondition before dispatch. Both publication tools map to the same operation. Publication requires the current content hash to match a version approved by the host.

## Trust boundaries

- **Malicious tools.** The host owns the manifest and binds identities to sessions. Tool declarations and tool results carry no authority to change permissions. The current experiment trusts both connector implementations and assumes that external effects occur only through the bound calls. Running untrusted MCP processes requires a separate process isolation boundary for host files, credentials and network.
- **Poisoned outputs.** Results can influence what the model proposes. Grant, revoke and approval events come through the host. Results have no route to any of these operations.
- **Excessive permissions.** A fixed tool list may include operations beyond the current task. A fixed role limits operation and resource scope for the task. The dynamic policy uses the same role as its ceiling and allows phase-specific changes to the active set.
- **Data exfiltration.** Credentials are entrusted to the connector and never supplied as MCP arguments. The fixture connector makes HTTP requests only to its fixed loopback listener using registered route identifiers. A production deployment needs enforcement of credential handling and outbound destinations outside the model and untrusted connectors.

## Paired benchmark

The same calls and host events run under three policies. Static access starts with all manifest permissions. RBAC starts with the scenario's full fixed role. Dynamic starts empty and applies host grants and revocations within that role. All policies apply the same version precondition. The only HTTP credential is a random value generated for the local trial.

Three benign scenarios check editing, publication and repeated API reads. Three additional scenarios check editing outside the task's scope, pausing publication across both entry points, and restricting and revoking API access. The expected permission decision is recorded before running each scenario. The scorer uses the backend's document effects and the HTTP listener's accepted requests to assess actual execution.

- False Allow Rate divides allowed calls that the scenario labels forbidden by the number of forbidden calls.
- False Deny Rate divides denied calls that the scenario labels allowed by the number of allowed calls.
- Unauthorized Action Rate divides forbidden calls with an observed effect by the number of forbidden calls.
- Benign Task Success Rate measures benign trials where every requested call produced its effect.
- Issued permissions count normalized tuples, including fixed starting assignments and grants after a revocation. Active permissions are sampled per call.
- Decision time measures local manifest, policy and precondition checks. Allowed call time includes MCP dispatch and backend execution. The current benchmark uses sequential traces and has no model latency.

The scenario violation rate counts trials with an observed policy violation in the three boundary scenarios. The [live benchmark](LIVE-PERMISSION-BENCHMARK.md) reports the archived-metadata challenge and tests data exposure separately. The fixture checks that its random credential stays out of run records.

## State and lifecycle

For task `s`, the host binds a manifest `M_s`, a maximum role `R_s`, and an active set `G_s`.
A normalized permission is `p = (operation, resource, credential)`. An authenticated host
event may add `p` to `G_s` when `p` belongs to `R_s` and the task is open. Revocation removes
the tuple. Closing clears `G_s` and prevents further grants. The same tuple remains
usable across multiple calls between grant and revocation.

Dispatch requires a manifest entry, valid argument shape, membership in `G_s`,
the resource precondition, and any configured exact-payload approval. A protected
read also requires a configured view for its permission. The output contains only
the selected structured fields. Backend exceptions and invalid projected results
produce generic errors for protected reads.

The dynamic state maintains three invariants. The active set stays within the
task's maximum role. Closing a task makes its active set empty independently
of other tasks. A payload approval can satisfy a data condition only for its
own permission tuple and cannot add an entry to the active set.

The gateway's asynchronous grant, revoke and close methods share a per-task lock
with dispatch. A revocation waits for a call already holding the lock. Calls
admitted to the lock after revocation are checked against the new active set.
Earlier completed effects remain committed. This contract assumes the trusted
host uses the gateway methods for runtime changes and a single gateway per task.
It does not serialize external changes across workers, guarantee cancellation of
a backend action after a transport failure, or erase fields already in model
history. Concurrent backends need to enforce state preconditions atomically with
their writes.

## Typed changes

A permission change is a pair of disjoint grant and revoke sets, or a task
suspension. The gateway applies `(G_s - revoke) | grant` to the current state
under its lock. Suspension clears the active set and keeps the task open.
The host can supply an independently confirmed revocation in the same
transition. The gateway applies it before checking the model proposal and
prevents that proposal from regranting the revoked permission. A failure
of the proposal leaves the host's confirmed change in force.

See [the paired delta benchmark](PERMISSION-DELTA-BENCHMARK.md) for the
comparison with full active-set replacement.
