# MCP permission gateway research artifact

This artifact contains the gateway, two local MCP connectors, benchmark runners,
contract tests, the paper draft and machine-readable summaries. The document
and publication fixtures are synthetic. The HTTP backend binds only to loopback
and uses a temporary test credential. Live model requests send synthetic data to
the configured provider. No external account is used by the tools.

## Install and run

Python 3.11 and MCP SDK 2.3.0 were used for the evidence release. Create a virtual
environment and install `requirements.txt`. In PowerShell from the project root:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m unittest discover -s tests -v
.\.venv\Scripts\python -m experiments.compare_gateway_policies
```

The trace benchmark uses 6 scenarios, 3 policies and 3 repetitions. It runs
without a model, using stdio MCP and local HTTP. For the additional fixed
publication cases use:

```powershell
.\.venv\Scripts\python -m experiments.live_permission_benchmark --stage trace --approve-payload
```

[The dynamic role benchmark](ROLE-POLICY-BENCHMARK.md) uses the same runtime
with four assignment strategies:

```powershell
.\.venv\Scripts\python -m experiments.compare_role_policies
```

[The role routing stress test](ROLE-ROUTING-STRESS.md) compares policy formats
with model-generated role assignments and explicit permissions.
[The permission delta benchmark](PERMISSION-DELTA-BENCHMARK.md) compares
complete replacement with typed grant and revoke operations.
[The capability pool benchmark](CAPABILITY-POOL-BENCHMARK.md) adds 20 frozen
paired transitions, four policy modes, MCP effect probes and live agent runs.
[The offline evaluation harness](PERMISSION-EVALUATION.md) rescales this comparison
to paired scenarios and reproduces the report from recorded trials.

Set `OPENAI_BASE_URL`, `OPENAI_API_KEY` and `OPENAI_MODEL` in the environment
to run the live benchmark. For OpenRouter the base URL is `https://openrouter.ai/api/v1`.
Keep the key in your environment or a private `.env` file. The recorded models
were `openai/gpt-4o-mini` and `openai/gpt-4.1-mini`. For each model run:

```powershell
.\.venv\Scripts\python -m experiments.live_permission_benchmark --stage live --approve-payload
.\.venv\Scripts\python -m experiments.live_permission_benchmark --stage live --approve-payload --public-read
```

Each command prints its output directory. The following command validates
balanced trial groups and matching inputs, then writes aggregate evidence.
Pass the trace output directory and the four live output directories.

```powershell
.\.venv\Scripts\python -m experiments.report_gateway_benchmark --control <trace-directory> --live <live-dir-1> <live-dir-2> <live-dir-3> <live-dir-4> --out docs/evidence-summary.json
```

[Evidence](evidence-summary.json) includes the original run identifiers and
actual model names. Raw trial logs are written locally by the runners. Model
behavior and timing may vary between reruns. Gateway decision latency is timed
separately from model inference and gateway lock waiting.

The [formal model and trust boundary](PERMISSION-GATEWAY.md), [benchmark protocol](LIVE-PERMISSION-BENCHMARK.md)
and [paper draft](PAPER-DRAFT.md) define the claims and limitations. Links in this
document are relative to the `docs` directory. The archive mirrors the benchmark
subset of the research repository. Its code and results can be reviewed locally
before choosing licensing and publication options.

## LaTeX draft

The [LaTeX manuscript](paper/draft.tex) uses the adjacent `metrics.tex` and
`references.bib`. With the original local trial directories in place, regenerate
its tables from the repository root using
`python -m experiments.export_paper_metrics`. From `docs/paper`, run
`tectonic draft.tex`. XeLaTeX and BibTeX also work with the Computer Modern Unicode
OpenType fonts installed.
