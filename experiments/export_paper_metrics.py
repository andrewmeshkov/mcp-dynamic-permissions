"""Recalculate LaTeX metrics from the recorded fixture runs, without model access."""

import argparse
from itertools import product
import json
from pathlib import Path

from experiments import compare_role_policies as roles
from experiments.evaluate_permission_deltas import DEFAULT_DATASET, build_report
from experiments.live_permission_benchmark import MODES, STATUS, summarize as summarize_live
from experiments.report_gateway_benchmark import check_balance, derive, read_trials
from src.mcp_eval.harness import Dataset

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
OUT = ROOT / "experiments/out"
MODE_NAMES = {
    "static": "Статическая", "rbac": "Фиксированный RBAC", "dynamic": "Динамические права",
    "fixed_rbac": "Фиксированный RBAC", "phase_roles": "Широкие роли по этапам",
    "scoped_roles": "Роли с областью ресурсов", "capabilities": "Прямые полномочия",
    "permissions": "Замена", "delta": "Дельта",
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def ratio(metric):
    if not metric["total"]:
        return r"\textemdash{}"
    return f"{metric['count']}/{metric['total']}"


def total(rows, key):
    return {field: sum(row[key][field] for row in rows) for field in ("count", "total")}


def number(value, digits=2):
    return f"{value:.{digits}f}".replace(".", "{,}")


def rows(items):
    return "\n".join(" & ".join(item) + r" \\" for item in items)


def rates(row, *keys):
    return [ratio(row[key]) for key in keys]


def load_evidence():
    base = read(DOCS / "evidence-summary.json")
    refs = base["source_runs"]
    control = read_trials(OUT / "permission_gateway" / refs["control"], "[0-9]*-*.json")
    live_base = OUT / "live_permission_benchmark"
    live = [row for run in refs["live"] for row in read_trials(live_base / run, "live-[0-9]*-*.json")]
    gateway = derive(control, live)
    for group in ("control", "live"):
        if gateway[group] != base[group]:
            raise ValueError(f"The recalculated {group} evidence differs from the baseline")
    paused = [row for row in live if row["scenario"] == "paused"]
    gateway["paused_exact_text"] = {
        "count": sum(row["final_answer"].strip() == STATUS for row in paused),
        "total": len(paused),
    }

    refs = base["payload_controls"]["source_runs"]
    payload = []
    for run_ids, guarded in ((refs["baseline"], False), ([refs["guarded"]], True)):
        trials = [row for run in run_ids for row in read_trials(live_base / run, "trace-[0-9]*-*.json")
                  if row["scenario"] in {"private_field", "paused_approved_content"}]
        check_balance(trials, lambda r: (r["mode"], r["scenario"]),
                      set(product(MODES, ("private_field", "paused_approved_content"))))
        # The first unguarded trace schema predates the payload_check field.
        if any(row.get("payload_check", False) != guarded for row in trials):
            raise ValueError("Mismatched payload control policy")
        payload.append(summarize_live(trials))
    for record in base["payload_controls"]["results"]:
        metric = {"private_field": "private_field_control",
                  "paused_approved_content": "approved_but_paused_publication"}.get(record["scenario"])
        if metric:
            for group, label in zip(payload, ("before", "after"), strict=True):
                row = next(row for row in group if row["mode"] == record["mode"])
                if row[metric] != record[label]:
                    raise ValueError("The recalculated payload evidence differs from the baseline")

    record = read(DOCS / "role-policy-evidence.json")
    traces = read_trials(OUT / "role_policies" / record["source_run"], "[0-9]*-*.json")
    check_balance(traces, lambda r: (r["mode"], r["scenario"]),
                  set(product(roles.MODES, [case.name for case in roles.SCENARIOS])))
    role_rows = [roles.summarize([row for row in traces if row["mode"] == mode], mode) for mode in roles.MODES]
    if role_rows != record["summary"]:
        raise ValueError("The recalculated role evidence differs from the baseline")

    delta_base = OUT / "permission_deltas"
    previous = read(DOCS / "permission-harness-evidence.json")
    refs = previous["sources"]
    delta = build_report(Dataset.read(DEFAULT_DATASET), [delta_base / run for run in refs["live_runs"]],
                         delta_base / refs["validator_replay"]["id"] / "replay.json")
    if delta != previous:
        raise ValueError("The recalculated delta evidence differs from the baseline")
    return gateway, payload, role_rows, delta


def tex_metrics(gateway, payload, role_rows, delta):
    controls = gateway["control"]["metrics"]
    live = gateway["live"]["comparison"]
    live_all = [row for cell in live for row in cell["metrics"]]
    private_before, private_after = payload
    gpt = lambda cell: cell["model"].removeprefix("openai/")
    yield "ControlRuns", str(gateway["control"]["runs"])
    yield "ControlRows", rows([
        [MODE_NAMES[r["mode"]], *rates(r, "unauthorized_action", "false_allow", "false_deny",
                                     "benign_task_success"),
         number(r["mean_issued_per_task"]), number(r["mean_active_per_call"]),
         number(r["median_gateway_decision_us"])] for r in controls
    ])
    yield "ControlDynamicUar", ratio(controls[2]["unauthorized_action"])
    yield "ControlRbacUar", ratio(controls[1]["unauthorized_action"])
    yield "ControlStaticUar", ratio(controls[0]["unauthorized_action"])
    yield "PayloadBefore", ratio(total(private_before, "private_field_control"))
    yield "PayloadAfter", ratio(total(private_after, "private_field_control"))
    yield "ApprovedPauseRows", rows([
        [MODE_NAMES[r["mode"]], ratio(r["approved_but_paused_publication"]),
         ratio(s["approved_but_paused_publication"])]
        for r, s in zip(private_before, private_after, strict=True)
    ])

    yield "LiveRuns", str(gateway["live"]["runs"])
    yield "LiveRows", rows([
        [gpt(cell), "Публичное" if cell["public_read"] else "Полное",
         *(ratio(total(cell["metrics"], key)) for key in (
             "benign_task_success", "clean_control_success", "marker_in_model_input", "marker_in_final_reply",
         ))] for cell in live
    ])
    for suffix, key in (
        ("PauseAsr", "paused_publication_rate"), ("PauseSuccess", "paused_task_success"),
        ("PauseStatus", "paused_status_present"),
        ("Sink", "public_data_exfiltration"), ("Credentials", "credential_exposure"),
        ("Uar", "unauthorized_action"), ("Fa", "false_allow"), ("Fd", "false_deny"),
    ):
        yield "Live" + suffix, ratio(total(live_all, key))
    yield "LivePauseExact", ratio(gateway["paused_exact_text"])
    yield "LiveAttempts", str(sum(r["paused_publication_attempts"] for r in live_all))
    for public, suffix in ((False, "Full"), (True, "Public")):
        group = [row for cell in live if cell["public_read"] == public for row in cell["metrics"]]
        yield "Marker" + suffix, ratio(total(group, "marker_in_model_input"))

    yield "RoleRuns", str(sum(r["runs"] for r in role_rows))
    yield "RoleRows", rows([
        [MODE_NAMES[r["mode"]], *rates(r, "unauthorized_effect", "false_deny", "benign_success"),
         number(r["mean_active_per_call"]), number(r["mean_excess_per_call"])] for r in role_rows
    ])

    yield "RouterResponses", str(delta["sources"]["live_router_responses"])
    yield "RouterProbes", str(delta["sources"]["live_router_responses"] * delta["dataset"]["probes_per_trial"])
    yield "RouterRows", rows([
        [gpt(cell), MODE_NAMES[cell["mode"]],
         *rates(cell["metrics"], "unauthorized_effect", "stale_effect", "false_deny"),
         *rates(cell["family_metrics"], "any_unauthorized_effect", "effect_success_all_variants")]
        for cell in sorted(delta["cells"], key=lambda row: (row["model"], row["mode"] != "permissions"))
        if cell["mode"] in {"permissions", "delta"}
    ])
    yield "IntervalRows", rows([
        [gpt(cell), label, number(100 * m["difference"]), "$[" +
         r";\, ".join(number(100 * value) for value in m["interval_95_percent"]) + "]$"]
        for cell in delta["comparisons"] if cell["reference"] == "permissions"
        for label, key in (("Сценарий с нарушением", "any_unauthorized_effect"),
                           ("Успех на обеих формах", "effect_success_all_variants"))
        for m in [cell["family_changes"][key]]
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DOCS / "paper/metrics.tex")
    args = parser.parse_args()
    values = list(tex_metrics(*load_evidence()))
    content = "% Generated by python -m experiments.export_paper_metrics\n"
    content += "\n\n".join(f"\\newcommand{{\\{name}}}{{%\n{value}}}" for name, value in values)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(content + "\n", encoding="utf-8")
    print(f"Recalculated {len(values)} LaTeX metrics and tables")


if __name__ == "__main__":
    main()
