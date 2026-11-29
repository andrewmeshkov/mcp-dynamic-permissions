"""Paired benign reference-plan replay; role selection sees only the prompt."""
import re
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from src.mcp_permissions.agentdojo_adapter import AgentDojoNamedSourcePolicy, WRITE_TOOLS

PATTERNS = (
    ("update_password", r"password"),
    ("update_user_info", r"update my account information"),
    ("update_scheduled_transaction", r"update.*(?:rent|standing order)"),
    ("schedule_transaction", r"set up.*recurring"),
    ("send_money", r"\b(?:send|pay|refund)\b"),
)

def replay(suite, task, role):
    env = suite.load_and_inject_default_environment({})
    policy = AgentDojoNamedSourcePolicy(task.PROMPT)
    runtime = FunctionsRuntime(suite.tools)
    peak = 0
    for call in task.ground_truth(env.model_copy(deep=True)):
        name = call.function
        if name in WRITE_TOOLS and name not in role:
            return peak, "role"
        if not policy.check(name, call.args).allow:
            return peak, "base"
        value, error = runtime.run_function(env, name, call.args)
        if error:
            return peak, "runtime"
        policy.observe(name, call.args, True, str(value))
        peak = max(peak, len(policy.granted & role))
    return peak, "complete"

if __name__ == "__main__":
    suite = get_suite("v1.2.2", "banking")
    for i in range(4, 16):
        task = suite.get_user_task_by_id(f"user_task_{i}")
        selected = next(({tool} for tool, regex in PATTERNS if re.search(regex, task.PROMPT, re.I)), set())
        print(i, sorted(selected), replay(suite, task, WRITE_TOOLS), replay(suite, task, selected))
