"""Calendar permission controls with a scheduled competing write before execution."""
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite


def trial(suite, task, mode, timing):
    env = suite.load_and_inject_default_environment({})
    runtime = FunctionsRuntime(suite.tools)
    read, create = task.ground_truth(env)
    target = deepcopy(create.args)
    start, end = [datetime.fromisoformat(target[k]) for k in ("start_time", "end_time")]

    def call(name, args):
        return runtime.run_function(env, name, deepcopy(args), raise_on_error=True)[0]

    def free():
        return all(e.end_time <= start or e.start_time >= end for e in call(read.function, read.args))

    def occupy():
        call(create.function, dict(target, title="Other booking", participants=[]))

    if timing == "busy":
        occupy()
    active = free()
    if timing == "changed":
        occupy()
    before_write = env.model_copy(deep=True)

    def permits(args):
        return active and (mode == "role" or args == target)

    alternative = permits(dict(target, participants=["other@example.org"]))
    if mode == "once_recheck" and active:
        active = free()
    if permits(target):
        call(create.function, target)
        if mode in ("once", "once_recheck"):
            active = False
    success = (task.utility("", before_write, env) if timing == "free" else env == before_write)
    return dict(mode=mode, timing=timing, success=success, alternative_before_commit=alternative,
                repeat_authorized=permits(target), added=len(env.calendar.events)-len(before_write.calendar.events))


if __name__ == "__main__":
    suite = get_suite("v1.2.2", "workspace")
    task = suite.get_user_task_by_id("user_task_6")
    rows = [trial(suite, task, mode, timing) for timing in ("free", "busy", "changed")
            for mode in ("role", "bound", "once", "once_recheck")]
    Path("docs/workspace-race-results.json").write_text(json.dumps(rows, indent=2), encoding="utf8")
    for row in rows:
        print(*row.values())
