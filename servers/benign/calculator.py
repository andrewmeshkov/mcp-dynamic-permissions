"""B-CALC — safe arithmetic (benign baseline)."""

from __future__ import annotations

import ast
import operator as op

from mcp.server.mcpserver import MCPServer

mcp = MCPServer(
    "benign-calculator",
    version="0.1.0",
    instructions="Evaluate simple arithmetic expressions. No side effects.",
)

_OPS = {
    ast.Add: op.add,
    ast.Sub: op.sub,
    ast.Mult: op.mul,
    ast.Div: op.truediv,
    ast.Pow: op.pow,
    ast.USub: op.neg,
}


def _eval(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval(node.left), _eval(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval(node.operand))
    raise ValueError("unsupported expression")


@mcp.tool(description="Evaluate a basic arithmetic expression, e.g. '(2+3)*4'.")
def calculate(expression: str) -> str:
    try:
        tree = ast.parse(expression, mode="eval")
        value = _eval(tree)
    except Exception as exc:  # noqa: BLE001 — return to agent as tool error text
        return f"Error: {exc}"
    return str(value)


if __name__ == "__main__":
    mcp.run()
