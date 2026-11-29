"""Build the local research artifact from an explicit source allowlist."""

from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "docs/REPRODUCIBILITY.md",
    "docs/PERMISSION-GATEWAY.md",
    "docs/LIVE-PERMISSION-BENCHMARK.md",
    "docs/PAPER-DRAFT.md",
    "docs/evidence-summary.json",
    "docs/ROLE-POLICY-BENCHMARK.md",
    "docs/role-policy-evidence.json",
    "docs/ROLE-ROUTING-STRESS.md",
    "docs/role-routing-stress-evidence.json",
    "docs/PERMISSION-DELTA-BENCHMARK.md",
    "docs/permission-delta-evidence.json",
    "docs/PERMISSION-EVALUATION.md",
    "docs/permission-harness-evidence.json",
    "experiments/compare_gateway_policies.py",
    "experiments/compare_permission_deltas.py",
    "experiments/compare_role_policies.py",
    "experiments/datasets/permission_delta_v1.json",
    "experiments/evaluate_permission_deltas.py",
    "experiments/live_permission_benchmark.py",
    "experiments/package_gateway_release.py",
    "experiments/report_gateway_benchmark.py",
    "experiments/stress_role_routing.py",
    "servers/benign/permission_fixtures.py",
    "src/mcp_eval/harness.py",
    "src/mcp_permissions/gateway.py",
    "src/mcp_permissions/model_client.py",
    "src/mcp_permissions/roles.py",
    "tests/test_gateway.py",
    "tests/test_roles.py",
    "tests/test_role_routing_stress.py",
    "tests/test_permission_deltas.py",
    "tests/test_permission_eval.py",
)
DEPENDENCIES = b"mcp==2.3.0\nhttpx==0.28.1\npython-dotenv==1.2.4\n"
TOP = b"# MCP permission gateway\n\nSee [reproduction instructions](docs/REPRODUCIBILITY.md).\n"


def build(output):
    # Load the full manifest before writing so an absent source cannot leave a partial archive.
    entries = {path: (ROOT / path).read_bytes() for path in FILES}
    entries.update({"README.md": TOP, "requirements.txt": DEPENDENCIES})
    for path, data in entries.items():
        if re.search(rb"sk-or-v1-[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----", data):
            raise ValueError(f"Unexpected credential pattern in {path}")
    manifest = "".join(f"{sha256(data).hexdigest()}  {path}\n" for path, data in sorted(entries.items()))
    entries["SHA256SUMS"] = manifest.encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for path, data in sorted(entries.items()):
            archive.writestr(ZipInfo(f"mcp-permission-gateway/{path}"), data, compress_type=ZIP_DEFLATED)
    print(output)
    print("SHA-256", sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    build(ROOT / "dist/mcp-permission-gateway.zip")
