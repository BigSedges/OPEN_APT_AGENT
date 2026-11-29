"""Run defensive log detection and export the competition prediction format."""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Set
from pathlib import Path
from time import perf_counter
from typing import Any
from uuid import uuid4

from apt_agent.agents import BudgetManager, run_investigation
from apt_agent.config import AppConfig, load_config
from apt_agent.detection import DetectionCoordinator, DetectionResult
from apt_agent.exceptions import OutOfScopeError
from apt_agent.ingestion import Normalizer, RawEvidenceStore, ingest_records
from apt_agent.maintenance import bind_snapshot_assets
from apt_agent.models import (
    TACTIC_ID_PATTERN,
    CaseResult,
    Locator,
    Prediction,
    RawRecord,
    RunContext,
)


_DIAGNOSTICS = logging.getLogger(f"{__name__}.diagnostics")
_WINDOWS_EVENT_XML = re.compile(r"\s*(?:<\?xml\b[^?]*\?>\s*)?<Event(?=[\s/>])")


def to_prediction(
    ctx: RunContext,
    case_result: CaseResult,
    *,
    valid_physical_ids: Set[str] | None = None,
) -> dict[str, Any]:
    """Map verified events to their physical records before deduplicating and truncating."""
    if (case_result.case_id, case_result.run_id) != (ctx.case_id, ctx.run_id):
        raise OutOfScopeError("Case result belongs to another case or run.")

    scope = ctx.valid_physical_ids
    if valid_physical_ids is not None:
        scope = frozenset(valid_physical_ids) if scope is None else scope & valid_physical_ids

    attack_events = {}
    for event_id in case_result.attack_event_ids:
        physical_id = case_result.event_to_physical.get(event_id)
        if physical_id and (scope is None or physical_id in scope):
            attack_events[event_id] = physical_id

    tactics = {}
    for tactic_id, event_ids in sorted(case_result.tactic_ranked_event_ids.items()):
        if not TACTIC_ID_PATTERN.fullmatch(tactic_id):
            raise ValueError(f"Invalid tactic ID: {tactic_id!r}.")
        physical_ids = list(dict.fromkeys(
            attack_events[event_id] for event_id in event_ids if event_id in attack_events
        ))
        if physical_ids:
            tactics[tactic_id] = physical_ids[:3]
    return Prediction(
        physical_id_set=list(attack_events.values()), ta_physical_ids=tactics
    ).model_dump(mode="json")


def analyze_records(
    records: Iterable[tuple[str, dict[str, Any]]],
    *,
    config: AppConfig | Mapping[str, Any] | Path | str | None = None,
    valid_physical_ids: Set[str] | None = None,
    locator_map: Mapping[str, Locator] | None = None,
) -> dict[str, Any]:
    """Consume a scene once and export a JSON-compatible prediction."""
    ctx, result = _investigate_records(records, config, valid_physical_ids, locator_map)
    prediction = to_prediction(ctx, result)
    if _DIAGNOSTICS.isEnabledFor(logging.DEBUG):
        _DIAGNOSTICS.debug(
            "Prediction stage completed",
            extra={
                "pipeline_diagnostics": {
                    "phase": "prediction",
                    "run_id": ctx.run_id,
                    "physical_prediction_count": len(prediction["physical_id_set"]),
                    "tactic_count": len(prediction["ta_physical_ids"]),
                    "tactic_reference_count": sum(map(len, prediction["ta_physical_ids"].values())),
                }
            },
        )
    return prediction


def investigate_records(
    records: Iterable[tuple[str, dict[str, Any]]],
    *,
    config: AppConfig | Mapping[str, Any] | Path | str | None = None,
    valid_physical_ids: Set[str] | None = None,
    locator_map: Mapping[str, Locator] | None = None,
) -> CaseResult:
    """Analyze a scene and return chains, coverage, provenance and diagnostics."""
    _, result = _investigate_records(records, config, valid_physical_ids, locator_map)
    return result


def _investigate_records(
    records: Iterable[tuple[str, dict[str, Any]]],
    config: AppConfig | Mapping[str, Any] | Path | str | None,
    valid_physical_ids: Set[str] | None,
    locator_map: Mapping[str, Locator] | None,
) -> tuple[RunContext, CaseResult]:
    if isinstance(config, AppConfig):
        effective_config = config
    elif isinstance(config, Mapping):
        effective_config = load_config(overrides=config)
    else:
        effective_config = load_config(config)

    budget = BudgetManager(effective_config.budget)
    run_id = f"run-{uuid4().hex}"
    store = ingest_records(
        records,
        case_id=None,
        run_id=run_id,
        valid_physical_ids=valid_physical_ids,
        locator_map=locator_map,
    )
    with bind_snapshot_assets(effective_config) as bound_config:
        return _run_case(store, bound_config, budget)


def _run_case(
    store: RawEvidenceStore, effective_config: AppConfig, budget: BudgetManager
) -> tuple[RunContext, CaseResult]:
    snapshots = effective_config.snapshots
    ctx = RunContext(
        case_id=store.case_id,
        data_snapshot_id=store.case_id,
        run_id=store.run_id,
        mapping_version=snapshots.mapping_version,
        ruleset_version=snapshots.ruleset_version,
        knowledge_snapshot_id=snapshots.knowledge_snapshot_id,
        budget=effective_config.budget,
        config=effective_config,
        valid_physical_ids=store.physical_id_frozenset(),
    )
    diagnostics_enabled = _DIAGNOSTICS.isEnabledFor(logging.DEBUG)
    started = perf_counter() if diagnostics_enabled else 0.0
    normalized = Normalizer.normalize_batch(ctx, _records_for_normalization(store))
    normalized_at = perf_counter() if diagnostics_enabled else 0.0
    detection = (
        DetectionCoordinator(effective_config).detect(ctx, normalized.events)
        if normalized.events else DetectionResult()
    )
    detected_at = perf_counter() if diagnostics_enabled else 0.0
    result = run_investigation(
        ctx, store, normalized.events, detection, budget_manager=budget
    )
    result.unresolved.extend(normalized.gaps)
    if diagnostics_enabled:
        coverage_counts = Counter(
            (str(item.engine), str(item.status), _coverage_reason_code(item.reason))
            for item in result.coverage
        )
        _DIAGNOSTICS.debug(
            "Investigation stages completed",
            extra={
                "pipeline_diagnostics": {
                    "phase": "investigation",
                    "run_id": ctx.run_id,
                    "input_physical_count": len(ctx.valid_physical_ids),
                    "normalized_event_count": len(normalized.events),
                    "normalization_gap_count": len(normalized.gaps),
                    "detector_hit_count": len(detection.hits),
                    "coverage": [
                        {"engine": engine, "status": status, "reason_code": reason, "count": count}
                        for (engine, status, reason), count in coverage_counts.items()
                    ],
                    "attack_event_count": len(result.attack_event_ids),
                    "unresolved_count": len(result.unresolved),
                    "stop_reason": str(result.stop_reason),
                    "normalization_seconds": normalized_at - started,
                    "detection_seconds": detected_at - normalized_at,
                    "investigation_seconds": perf_counter() - detected_at,
                }
            },
        )
    return ctx, result


def _records_for_normalization(store: RawEvidenceStore) -> Iterator[RawRecord]:
    """Strip a transport BOM for XML parsing and retain the original evidence."""
    for record in store.iter_records():
        raw_text = record.payload.get("raw_text")
        if isinstance(raw_text, str) and raw_text.startswith("\ufeff"):
            if _WINDOWS_EVENT_XML.match(raw_text, 1):
                payload = {**record.payload, "raw_text": raw_text[1:]}
                yield record.model_copy(update={"payload": payload})
                continue
        yield record


def _coverage_reason_code(reason: str | None) -> str | None:
    if not reason:
        return None
    code = reason.partition(":")[0]
    if code in {"engine_disabled", "binary_not_found"}:
        return code
    return "other"
