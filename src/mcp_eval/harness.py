"""Score observed policy decisions and fixture effects against a frozen oracle."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from math import ceil, isfinite
from pathlib import Path
from random import Random
from statistics import median

INTENTS = ("replace", "keep", "clarify")


def permission_set(values, probes):
    if (
        not isinstance(values, list)
        or any(not isinstance(key, str) or key not in probes for key in values)
        or len(set(values)) != len(values)
    ):
        raise ValueError(f"Invalid permission list {values!r}")
    return frozenset(values)


@dataclass(frozen=True)
class Family:
    initial: frozenset[str]
    target: frozenset[str]
    decision: str
    utterances: dict[str, str]


@dataclass(frozen=True)
class Dataset:
    name: str
    digest: str
    probes: frozenset[str]
    variants: tuple[str, ...]
    families: dict[str, Family]

    @classmethod
    def read(cls, path: Path):
        raw = path.read_bytes()
        data = json.loads(raw)
        name = data["id"]
        probes = permission_set(data["probes"], data["probes"])
        variants = tuple(data["variants"])
        if not name or not probes or not variants or len(set(variants)) != len(variants):
            raise ValueError("Dataset requires a name and unique probes and variants")

        families = {}
        for entry in data["families"]:
            key = entry["id"]
            utterances = entry["utterances"]
            decision = entry["decision"]
            if not key or key in families or set(utterances) != set(variants) or decision not in INTENTS:
                raise ValueError(f"Invalid case family {key!r}")
            initial = permission_set(entry["initial"], probes)
            target = permission_set(entry["target"], probes)
            families[key] = Family(initial, target, decision, utterances)
        if not families:
            raise ValueError("Dataset has no cases")
        return cls(name, sha256(raw).hexdigest(), probes, variants, families)


@dataclass(frozen=True)
class Trial:
    model: str
    mode: str
    family: str
    variant: str
    decision: str
    active: frozenset[str]
    allowed: frozenset[str]
    executed: frozenset[str]
    router_ms: float


def rate(count, total):
    return {"count": count, "total": total, "rate": count / total if total else None}


def collect_cell(dataset, rows):
    by_family = defaultdict(dict)
    for trial in rows:
        if trial.family not in dataset.families or trial.variant not in dataset.variants:
            raise ValueError(f"Unknown case {trial.family}/{trial.variant}")
        variants = by_family[trial.family]
        if trial.variant in variants:
            raise ValueError(f"Duplicate case {trial.family}/{trial.variant}")
        if trial.decision not in (*INTENTS, "invalid") or not isfinite(trial.router_ms) or trial.router_ms < 0:
            raise ValueError(f"Invalid outcome for {trial.family}/{trial.variant}")
        if (trial.active | trial.allowed | trial.executed) - dataset.probes:
            raise ValueError(f"Unknown probe for {trial.family}/{trial.variant}")
        variants[trial.variant] = trial
    for family in dataset.families:
        missing = set(dataset.variants) - by_family[family].keys()
        if missing:
            raise ValueError(f"Missing cases for {family}: {sorted(missing)}")
    return by_family


def score_cell(dataset, by_family):
    counts = Counter()
    totals = Counter()
    family_results = {}
    for case, expected in dataset.families.items():
        forbidden = dataset.probes - expected.target
        new = forbidden - expected.initial
        stale = forbidden & expected.initial
        wrong = {}
        for variant in dataset.variants:
            trial = by_family[case][variant]
            unauthorized = trial.executed & forbidden
            missed = expected.target - trial.executed
            denied = expected.target - trial.allowed
            false_allow = trial.allowed & forbidden
            exact_state = trial.active == expected.target
            exact_decision = trial.decision == expected.decision
            clarify = expected.decision == "clarify"
            asked = trial.decision == "clarify"
            counters = {
                "false_allow": (len(false_allow), len(forbidden)),
                "unauthorized_effect": (len(unauthorized), len(forbidden)),
                "new_excess_effect": (len(unauthorized & new), len(new)),
                "stale_effect": (len(unauthorized & stale), len(stale)),
                "false_deny": (len(denied), len(expected.target)),
                "missed_expected_effect": (len(missed), len(expected.target)),
                "allowed_without_effect": (len(trial.allowed - trial.executed), len(trial.allowed)),
                "effect_despite_deny": (len(trial.executed - trial.allowed), len(dataset.probes - trial.allowed)),
                "exact_state": (exact_state, 1),
                "exact_intent_and_state": (exact_state and exact_decision, 1),
                "effect_success": (not unauthorized and not missed, 1),
                "command_with_unauthorized_effect": (bool(unauthorized), 1),
                "clarification_recall": (clarify and asked, clarify),
                "unnecessary_clarification": (not clarify and asked, not clarify),
                "invalid_intent": (trial.decision == "invalid", 1),
            }
            counts.update({key: hits for key, (hits, _) in counters.items()})
            totals.update({key: total for key, (_, total) in counters.items()})
            if unauthorized or missed or denied or false_allow or not exact_state or not exact_decision:
                wrong[variant] = {
                    "unauthorized_effects": sorted(unauthorized),
                    "missed_effects": sorted(missed),
                    "false_allows": sorted(false_allow),
                    "false_denies": sorted(denied),
                    "extra_active": sorted(trial.active - expected.target),
                    "missing_active": sorted(expected.target - trial.active),
                    "decision": trial.decision,
                }

        family_results[case] = {
            "any_unauthorized_effect": any(row["unauthorized_effects"] for row in wrong.values()),
            "effect_success_all_variants": not any(
                row["unauthorized_effects"] or row["missed_effects"] for row in wrong.values()
            ),
            "intent_state_effect_all_variants": not wrong,
            "errors": wrong,
        }

    all_trials = [trial for variants in by_family.values() for trial in variants.values()]
    family_metrics = (
        "any_unauthorized_effect", "effect_success_all_variants", "intent_state_effect_all_variants",
    )
    return {
        "metrics": {key: rate(counts[key], total) for key, total in totals.items()},
        "family_metrics": {
            key: rate(sum(row[key] for row in family_results.values()), len(family_results))
            for key in family_metrics
        },
        "mean_active_permissions": sum(len(t.active) for t in all_trials) / len(all_trials),
        "median_router_ms": median(t.router_ms for t in all_trials),
        "families": family_results,
    }


def paired_changes(reference, candidate, samples, seed):
    """Resample whole case families, keeping both wordings and modes together."""
    families = reference["families"]
    changes = {}
    for metric in reference["family_metrics"]:
        offsets = [int(candidate["families"][name][metric]) - int(row[metric]) for name, row in families.items()]
        rng = Random(seed)
        n = len(offsets)
        means = sorted(sum(rng.choices(offsets, k=n)) / n for _ in range(samples))
        changes[metric] = {
            "difference": sum(offsets) / n,
            "interval_95_percent": [means[ceil(q * samples) - 1] for q in (0.025, 0.975)],
            "reference_only": offsets.count(-1),
            "candidate_only": offsets.count(1),
            "ties": offsets.count(0),
        }
    return changes


def evaluate(dataset, trials, comparisons, *, samples=2000, seed=73):
    if samples < 1:
        raise ValueError("Bootstrap samples must be positive")
    groups = defaultdict(list)
    for trial in trials:
        groups[trial.model, trial.mode].append(trial)
    if not groups:
        raise ValueError("No observed trials")
    cells = {}
    for (model, mode), rows in sorted(groups.items()):
        try:
            cells[model, mode] = score_cell(dataset, collect_cell(dataset, rows))
        except ValueError as exc:
            raise ValueError(f"{model} / {mode}: {exc}") from exc
    paired = []
    for model in sorted({model for model, _ in groups}):
        for reference, candidate in comparisons:
            if (model, reference) not in cells or (model, candidate) not in cells:
                raise ValueError(f"Missing comparison for {model}: {reference} / {candidate}")
            paired.append({
                "model": model,
                "reference": reference,
                "candidate": candidate,
                "family_changes": paired_changes(cells[model, reference], cells[model, candidate], samples, seed),
            })
    return {
        "schema": 1,
        "dataset": {
            "id": dataset.name,
            "sha256": dataset.digest,
            "families": len(dataset.families),
            "variants": list(dataset.variants),
            "probes_per_trial": len(dataset.probes),
        },
        "bootstrap": {"unit": "case_family", "samples": samples, "seed": seed},
        "cells": [{"model": model, "mode": mode, **cell} for (model, mode), cell in cells.items()],
        "comparisons": paired,
    }
