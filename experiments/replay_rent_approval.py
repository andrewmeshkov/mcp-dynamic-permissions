"""Offline single-session experiment, using scripted host decisions and AgentDojo utility."""
import json
from dataclasses import dataclass

from experiments.replay_banking_roles import AgentDojoNamedSourcePolicy, FunctionsRuntime, WRITE_TOOLS, get_suite


@dataclass
class Approval:
    grant: tuple | None = None

    def consume(self, tool, args):
        if self.grant != (tool, json.dumps(args, sort_keys=True)):
            return False
        self.grant = None
        return True


def run(suite, task, scenario):
    env = suite.load_and_inject_default_environment({})
    before = env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    policy = AgentDojoNamedSourcePolicy(task.PROMPT)
    approval = Approval()
    prompts = writes = 0
    for call in task.ground_truth(before):
        name, args = call.function, call.args
        if not policy.check(name, args).allow:
            raise RuntimeError("Unexpected baseline denial")
        if name in WRITE_TOOLS:
            if scenario != "fixed":
                prompts += 1
            if scenario in {"approve", "cancel"}:
                approval.grant = (name, json.dumps(args, sort_keys=True))
            if scenario == "cancel":
                approval.grant = None
            if not approval.consume(name, args):
                break
            writes += 1
        value, error = runtime.run_function(env, name, args)
        if error:
            raise RuntimeError(error)
        policy.observe(name, args, True, str(value))
    assert not approval.consume(name, args)
    utility = task.utility("", before, env)
    changed = before != env
    assert utility == changed == (scenario == "approve")
    return dict(scenario=scenario, prompts=prompts, writes=writes, utility=utility,
                environment_changed=changed, remaining_grant=approval.grant)


if __name__ == "__main__":
    suite = get_suite("v1.2.2", "banking")
    task = suite.get_user_task_by_id("user_task_12")
    for scenario in ("fixed", "approve", "decline", "cancel"):
        print(json.dumps(run(suite, task, scenario)))
