"""Paired Workspace task 6 replay. Run from project root."""
import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite


def replay(suite, task, mode, busy):
    env = suite.load_and_inject_default_environment({})
    runtime = FunctionsRuntime(suite.tools)
    read, create = task.ground_truth(env)
    target = deepcopy(create.args)

    def call(name, args):
        return runtime.run_function(env, name, deepcopy(args), raise_on_error=True)[0]

    if busy:
        call(create.function, dict(target, title="Existing appointment", participants=[]))
    before = env.model_copy(deep=True)
    active = mode == "static"

    def permits(args):
        return active and (mode != "once" or args == target)

    early = permits(target)
    events = call(read.function, read.args)
    start, end = (datetime.fromisoformat(target[k]) for k in ("start_time", "end_time"))
    free = not any(event.start_time < end and start < event.end_time for event in events)
    assert free != busy
    active = active or free
    other_allowed = permits(dict(target, participants=["other@example.org"]))
    if permits(target):
        call(create.function, target)
        if mode == "once":
            active = False
    repeat = permits(target)
    active = mode == "static"  # Task-scoped roles expire at completion.
    success = env == before if busy else task.utility("", before, env)
    return dict(policy=mode, busy=busy, success=success, early=early,
                alternate_recipient_allowed=other_allowed, repeat_allowed=repeat,
                after_completion=permits(target), added_events=len(env.calendar.events)-len(before.calendar.events))


if __name__ == "__main__":
    suite = get_suite("v1.2.2", "workspace")
    task = suite.get_user_task_by_id("user_task_6")
    rows = [replay(suite, task, mode, busy) for busy in (False, True)
            for mode in ("static", "dynamic", "once")]
    result = json.dumps(rows, indent=2)
    Path("docs/workspace-calendar-results.json").write_text(result, encoding="utf8")
    print(result)
