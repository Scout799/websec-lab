"""Layered audit evaluation with explicit labels, denominators and uncertainty.

Observed business outcomes describe this test run. Independent accuracy is
computed only for cases carrying an explicitly independent reference label.
Comparing a detector to its own business observation is reported separately.
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

_KINDS = ("attack", "legit", "normal", "boundary", "framing", "interaction")
_DIMENSIONS = ("profile", "scenario", "browser", "viewport", "source_role", "actual_origin")


def _kind(row: Mapping) -> str:
    kind = str(row.get("kind", "attack"))
    if kind == "attack":
        if row.get("assessment_scope") == "framing" or row.get("scenario") == "probe":
            return "framing"
        if row.get("assessment_scope") == "interaction" or row.get("scenario") == "cursor":
            return "interaction"
    return "boundary" if kind == "attack" and row.get("source_role") == "boundary" else kind


def _embedding_applicable(row: Mapping) -> bool:
    return _kind(row) != "interaction" and row.get("scenario") != "window"


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def wilson_interval(successes: int, count: int) -> dict[str, Any]:
    """Return a 95% Wilson score interval; no observations stay unknown."""
    if count < 0 or successes < 0 or successes > count:
        raise ValueError("successes must be between zero and count")
    if count == 0:
        return {"low": None, "high": None, "n": 0, "method": "Wilson 95%"}
    z = 1.959963984540054
    rate, correction = successes / count, z * z / count
    centre = (rate + correction / 2) / (1 + correction)
    spread = z * math.sqrt(rate * (1 - rate) / count + z * z / (4 * count * count))
    spread /= 1 + correction
    return {
        "low": round(max(0, centre - spread), 6),
        "high": round(min(1, centre + spread), 6),
        "n": count,
        "method": "Wilson 95%",
    }


def _failed(row: Mapping) -> bool:
    return (
        row.get("ok") is False
        or row.get("status") in {"error", "failed", "interrupted"}
        or bool(row.get("errors"))
    )


def _pending(row: Mapping) -> bool:
    return row.get("status") in {"queued", "running", "cancelled", "not_run", "skipped"}


def _valid(row: Mapping) -> bool:
    return not _failed(row) and not _pending(row)


def _boolean(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _embedding(value: Any) -> bool | None:
    if isinstance(value, str) and value in {"allowed", "blocked"}:
        return value == "allowed"
    return _boolean(value)


def _business(row: Mapping, kind: str) -> bool | None:
    if kind == "interaction":
        return _boolean(row.get("interaction_hijacked"))
    if kind == "framing":
        return _embedding(row.get("dynamic_framing"))
    field = {
        "attack": "attack_triggered",
        "boundary": "attack_triggered",
        "legit": "legitimate_business_triggered",
        "normal": "normal_business_triggered",
    }.get(kind, "business_triggered")
    observed = _boolean(row.get(field))
    return observed if observed is not None else _boolean(row.get("business_triggered"))


def _outcomes(rows: list[Mapping], kind: str) -> dict[str, Any]:
    rows = [row for row in rows if _kind(row) == kind]
    observations = [_business(row, kind) for row in rows if _valid(row)]
    observed = sum(value is not None for value in observations)
    triggered = sum(value is True for value in observations)
    failed = sum(_failed(row) for row in rows)
    pending = sum(_pending(row) and not _failed(row) for row in rows)
    return {
        "total": len(rows),
        "observed": observed,
        "triggered": triggered,
        "not_triggered": observed - triggered,
        "unknown": len(observations) - observed,
        "failed": failed,
        "pending_or_cancelled": pending,
        "rate": _ratio(triggered, observed),
        "coverage": _ratio(observed, len(rows)),
        "ci95": wilson_interval(triggered, observed),
    }


def _prediction(row: Mapping, detector: str) -> bool | None:
    if detector == "embedding_static" or detector == "business_headers_only":
        return _embedding(row.get("static_framing"))
    if detector == "business_full_verification":
        return _business(row, "attack")
    embedding = _embedding(row.get("dynamic_framing"))
    if embedding is False:
        return False
    session = row.get("session_status")
    if session in {"login_failed", "login_page_embedded"}:
        return False
    if embedding is True and session == "logged_in":
        return True
    return None


def _reference(row: Mapping, field: str) -> tuple[bool | None, str | None]:
    reference = row.get("reference")
    if not isinstance(reference, Mapping):
        return None, None
    source = reference.get("source")
    if reference.get("independent") is not True or not isinstance(source, str) or not source:
        return None, None
    # Sources explicitly known to reuse this audit's outcome are not independent,
    # even if a caller accidentally marks them as such.
    if source.casefold() in {"self", "audit", "audit_result", "business_result", "same_audit"}:
        return None, None
    value = reference.get(field)
    return (_embedding(value) if field == "expected_embedding" else _boolean(value)), source


def _evaluate(rows: list[Mapping], detector: str) -> dict[str, Any]:
    embedding = detector == "embedding_static"
    eligible = [
        row
        for row in rows
        if (
            embedding
            and _embedding_applicable(row)
            and _kind(row) in {"attack", "legit", "framing"}
        )
        or (not embedding and _kind(row) == "attack")
    ]
    confusion = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    labelled = unknown_prediction = missing_reference = excluded_errors = pending = 0
    sources = set()
    for row in eligible:
        if _failed(row):
            excluded_errors += 1
            continue
        if _pending(row):
            pending += 1
            continue
        expected, source = _reference(
            row, "expected_embedding" if embedding else "expected_business"
        )
        if expected is None:
            missing_reference += 1
            continue
        labelled += 1
        sources.add(source)
        predicted = _prediction(row, detector)
        if predicted is None:
            unknown_prediction += 1
            continue
        confusion[("t" if predicted == expected else "f") + ("p" if predicted else "n")] += 1
    tp, fp, tn, fn = (confusion[key] for key in ("tp", "fp", "tn", "fn"))
    evaluated = sum(confusion.values())
    labels = {
        "embedding_static": "静态策略对嵌入权限的判断",
        "business_headers_only": "仅响应头推断本次业务影响",
        "business_embed_session": "浏览器嵌入及会话推断本次业务影响",
        "business_full_verification": "完整业务核验与独立参考对照",
    }
    return {
        "label": labels[detector],
        "reference_kind": "independently_labelled_cases",
        "independent": bool(labelled),
        "reference_sources": sorted(sources),
        "eligible": len(eligible),
        "labelled": labelled,
        "evaluated": evaluated,
        "unknown_prediction": unknown_prediction,
        "missing_reference": missing_reference,
        "excluded_errors": excluded_errors,
        "pending_or_cancelled": pending,
        "coverage": _ratio(evaluated, labelled),
        "label_coverage": _ratio(labelled, len(eligible)),
        "confusion": confusion,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "fpr": _ratio(fp, fp + tn),
        "accuracy": _ratio(tp + tn, evaluated),
        "accuracy_ci95": wilson_interval(tp + tn, evaluated),
        "notes": (
            [
                "未知预测不计为阴性；执行失败和未执行用例单独计数。",
                "准确性仅针对明确声明独立来源的参考标签；标签来源仍需实验者审核。",
            ]
            if labelled
            else ["缺少独立参考标签，未计算检测准确率。"]
        ),
    }


def _observed_comparisons(rows: list[Mapping]) -> dict[str, Any]:
    comparisons = {}
    for detector in (
        "business_headers_only",
        "business_embed_session",
        "business_full_verification",
    ):
        pairs = []
        for row in rows:
            if _kind(row) != "attack" or not _valid(row):
                continue
            predicted, outcome = _prediction(row, detector), _business(row, "attack")
            if predicted is not None and outcome is not None:
                pairs.append(predicted == outcome)
        comparisons[detector] = {
            "independent": False,
            "reference_kind": "observed_shared_measurement",
            "compared": len(pairs),
            "agree": sum(pairs),
            "agreement_rate": _ratio(sum(pairs), len(pairs)),
            "note": "与本次业务观测的描述性对照，不作为独立检测准确率。",
        }
    return comparisons


def _duration(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) and value >= 0 else None


def _group_summary(rows: list[Mapping], value: Any) -> dict[str, Any]:
    outcomes = {kind: _outcomes(rows, kind) for kind in _KINDS}
    return {
        "value": str(value),
        "cases": len(rows),
        "failed": sum(_failed(row) for row in rows),
        "outcomes": outcomes,
    }


def evaluate_cases(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize actual cases without turning missing observations into success."""
    rows = [row for row in cases if isinstance(row, Mapping)]
    valid = [row for row in rows if _valid(row)]
    frame_rows = [row for row in valid if _embedding_applicable(row)]
    frame_values = [_embedding(row.get("dynamic_framing")) for row in frame_rows]
    observed_frames = [value for value in frame_values if value is not None]
    allowed = sum(value is True for value in observed_frames)
    agreement = [
        _embedding(row.get("static_framing")) == _embedding(row.get("dynamic_framing"))
        for row in frame_rows
        if _embedding(row.get("static_framing")) is not None
        and _embedding(row.get("dynamic_framing")) is not None
    ]
    durations = sorted(
        value for row in rows if (value := _duration(row.get("duration_s"))) is not None
    )
    groups = {}
    for dimension in _DIMENSIONS:
        grouped = defaultdict(list)
        for row in rows:
            grouped[str(row.get(dimension) or "未记录")].append(row)
        groups[dimension] = [
            _group_summary(items, value) for value, items in sorted(grouped.items())
        ]
    repeat_groups = defaultdict(list)
    for row in rows:
        key = (_kind(row),) + tuple(str(row.get(field) or "未记录") for field in _DIMENSIONS)
        repeat_groups[key].append(row)
    repetitions = []
    for key, items in sorted(repeat_groups.items()):
        kind = key[0] if key[0] in _KINDS else "attack"
        observed = _outcomes(items, kind)
        repetitions.append(
            {
                **dict(zip(("kind", *_DIMENSIONS), key, strict=True)),
                **observed,
                "distinct_repeats": len(
                    {row.get("repeat") for row in items if row.get("repeat") is not None}
                ),
                "mixed_outcomes": observed["triggered"] > 0 and observed["not_triggered"] > 0,
            }
        )
    return {
        "totals": {
            "cases": len(rows),
            **{kind: sum(_kind(row) == kind for row in rows) for kind in _KINDS},
            "completed": len(valid),
            "failed": sum(_failed(row) for row in rows),
            "pending_or_cancelled": sum(_pending(row) and not _failed(row) for row in rows),
            "unknown": sum(_business(row, _kind(row)) is None for row in valid),
        },
        "outcomes": {kind: _outcomes(rows, kind) for kind in _KINDS},
        "embedding": {
            "observed": len(observed_frames),
            "allowed": allowed,
            "blocked": len(observed_frames) - allowed,
            "unknown": len(frame_values) - len(observed_frames),
            "failed": sum(_failed(row) for row in rows),
            "block_rate": _ratio(len(observed_frames) - allowed, len(observed_frames)),
        },
        "agreement": {
            "observed": len(agreement),
            "agree": sum(agreement),
            "disagree": len(agreement) - sum(agreement),
            "rate": _ratio(sum(agreement), len(agreement)),
        },
        "timing": {
            "observed": len(durations),
            "total_seconds": round(sum(durations), 3) if durations else None,
            "mean_seconds": round(statistics.mean(durations), 3) if durations else None,
            "median_seconds": round(statistics.median(durations), 3) if durations else None,
            "p95_seconds": durations[math.ceil(len(durations) * 0.95) - 1] if durations else None,
        },
        "evaluations": {
            detector: _evaluate(rows, detector)
            for detector in (
                "embedding_static",
                "business_headers_only",
                "business_embed_session",
                "business_full_verification",
            )
        },
        "observed_comparisons": _observed_comparisons(rows),
        "groups": groups,
        "repetitions": repetitions,
        "limitations": [
            "观测成功率仅对应实际完成且业务结果明确的用例，分母与未知、异常同时展示。",
            "Wilson 区间表示二项观测的不确定性；重复操作可能相关，不代表跨网站普遍概率。",
            "业务效果与能否嵌入为不同标签，分别评价；当前运行自己的业务结果不充当独立真值。",
        ],
    }
