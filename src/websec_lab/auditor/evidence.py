"""Build a public, read-only evidence view from a persisted audit report."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_REDACTED = "[redacted]"
_UNKNOWN = "未采集"
_SENSITIVE = (
    "cookie",
    "authorization",
    "password",
    "secret",
    "token",
    "csrf",
    "credential",
    "api_key",
    "api-key",
    "apikey",
    "session_id",
    "session-id",
)
_TRANSFER_KEYS = {"id", "recipient", "amount_cents", "note", "status", "audit_run_id", "created_at"}
_GRANT_KEYS = {"id", "client_name", "scope", "active", "audit_run_id", "created_at", "revoked_at"}


def _get(report: Any, key: str, default: Any = None) -> Any:
    return (
        report.get(key, default) if isinstance(report, Mapping) else getattr(report, key, default)
    )


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _sensitive(key: str) -> bool:
    return any(word in key.casefold() for word in _SENSITIVE)


def _public_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"}:
            return value
        host = parts.netloc.rsplit("@", 1)[-1]
        query = [
            (
                key,
                (
                    _REDACTED
                    if _sensitive(key)
                    else _public_url(val) if val.startswith(("http://", "https://")) else val
                ),
            )
            for key, val in parse_qsl(parts.query, keep_blank_values=True)
        ]
        # Fragments can hold bearer tokens and are not sent in HTTP requests.
        return urlunsplit((parts.scheme, host, parts.path, urlencode(query), ""))
    except ValueError:
        return _UNKNOWN


def _public(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _REDACTED if _sensitive(str(key)) else _public(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_public(item) for item in value]
    if isinstance(value, str) and value.startswith(("http://", "https://")):
        return _public_url(value)
    return value


def _money(value: Any) -> str:
    if not isinstance(value, int) or isinstance(value, bool):
        return _UNKNOWN
    return f"{Decimal(value) / 100:.2f}"


def _count(value: Any) -> int | None:
    return len(value) if isinstance(value, list) else None


def _time(value: Any) -> str:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            stamp = datetime.fromtimestamp(value, UTC)
        elif isinstance(value, str):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                return _UNKNOWN
            stamp = stamp.astimezone(UTC)
        else:
            return _UNKNOWN
        return stamp.isoformat(sep=" ", timespec="milliseconds").replace("+00:00", " UTC")
    except (ValueError, OverflowError, OSError):
        return _UNKNOWN


def _records(value: Any, fields: set[str]) -> list[dict]:
    return (
        [
            _public({key: val for key, val in item.items() if key in fields})
            for item in value
            if isinstance(item, dict)
        ]
        if isinstance(value, list)
        else []
    )


def _state(value: Any) -> dict | None:
    if not isinstance(value, dict):
        return None
    result = {}
    if "balance_cents" in value:
        result["balance_cents"] = value["balance_cents"]
    for key, fields in (("transfers", _TRANSFER_KEYS), ("grants", _GRANT_KEYS)):
        if key in value:
            result[key] = _records(value[key], fields) if isinstance(value[key], list) else None
    return _public(result) if result else None


def _business(dynamic: dict) -> dict:
    click = _dict(dynamic.get("clickjacking"))
    before, after = _dict(click.get("state_before")), _dict(click.get("state_after"))
    delta = _dict(click.get("business_delta"))
    raw_delta = _public(
        {
            key: value
            for key, value in delta.items()
            if key
            in {
                "balance_delta_cents",
                "removed_grant_ids",
                "changed",
                "attributed_changed",
                "attribution_basis",
                "audit_run_id",
                "note",
            }
        }
    )
    for key in (
        "new_transfers",
        "attributed_transfers",
        "unrelated_transfers",
        "new_grants",
        "attributed_grants",
        "unrelated_grants",
    ):
        if key in delta:
            raw_delta[key] = _records(
                delta[key], _GRANT_KEYS if key.endswith("grants") else _TRANSFER_KEYS
            )
    return {
        "before_balance": _money(before.get("balance_cents")),
        "after_balance": _money(after.get("balance_cents")),
        "delta_balance": _money(delta.get("balance_delta_cents")),
        "before_transfer_count": _count(before.get("transfers")),
        "after_transfer_count": _count(after.get("transfers")),
        "before_grant_count": _count(before.get("grants")),
        "after_grant_count": _count(after.get("grants")),
        "basis": delta.get("attribution_basis") or "unconfirmed",
        "marker": delta.get("audit_run_id"),
        "attributed_transfers": _records(delta.get("attributed_transfers"), _TRANSFER_KEYS),
        "attributed_grants": _records(delta.get("attributed_grants"), _GRANT_KEYS),
        "unrelated_transfer_count": _count(delta.get("unrelated_transfers")),
        "unrelated_grant_count": _count(delta.get("unrelated_grants")),
        "raw_states": {
            "state_before": _state(click.get("state_before")),
            "state_after": _state(click.get("state_after")),
            "business_delta": raw_delta if delta else None,
        },
    }


def _log_path(dynamic: dict, evidence: dict, name: str) -> Path | None:
    """Resolve only the named log in the run's declared evidence location."""
    explicit = evidence.get(name)
    if isinstance(explicit, str) and explicit:
        path = Path(explicit)
        if path.name == name:
            return path
    directory = dynamic.get("evidence_dir")
    return Path(directory) / name if isinstance(directory, str) and directory else None


def _read_log(dynamic: dict, evidence: dict, name: str, missing: list[str]) -> Any:
    path = _log_path(dynamic, evidence, name)
    if path is None:
        missing.append(f"{name} 未采集或文件已不存在。")
        return None
    try:
        if not path.is_file():
            missing.append(f"{name} 未采集或文件已不存在。")
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        missing.append(f"{name} 无法读取或格式损坏。")
        return None


def _target_key(url: str) -> tuple[str, str, int, str] | None:
    try:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        return (
            parts.scheme.casefold(),
            parts.hostname.casefold(),
            parts.port or (443 if parts.scheme == "https" else 80),
            parts.path or "/",
        )
    except (TypeError, ValueError):
        return None


def _matches_target(url: Any, target: str, multistep: bool) -> bool:
    if not isinstance(url, str):
        return False
    key, expected = _target_key(url), _target_key(target)
    if key is None or expected is None:
        return False
    if key == expected:
        return True
    return bool(
        multistep
        and key[:3] == expected[:3]
        and expected[3] == "/lab/quick-transfer"
        and key[3] == "/lab/quick-grant"
    )


def build_evidence_view(report: Any) -> dict[str, Any]:
    """Expose saved observations without running a browser or inferring missing facts."""
    dynamic = _dict(_get(report, "dynamic"))
    evidence = _dict(_get(report, "evidence"))
    target = str(_get(report, "target_url", ""))
    business = _business(dynamic)
    scenario_evidence = _public(_dict(dynamic.get("scenario_evidence")))
    business_expected = scenario_evidence.get("mode") not in {"interaction", "framing"}
    missing: list[str] = []
    available: list[dict[str, str]] = []
    if business_expected and business["raw_states"]["state_before"] is None:
        missing.append("未采集点击前业务快照。")
    if business_expected and business["raw_states"]["state_after"] is None:
        missing.append("未采集点击后业务快照。")
    if all(business["raw_states"].get(key) is not None for key in ("state_before", "state_after")):
        available.append({"name": "report.json", "label": "点击前后业务快照及记录差分"})
    multistep = "scenario=multistep" in str(_dict(dynamic.get("clickjacking")).get("note", ""))
    if scenario_evidence:
        available.append({"name": "scenario_evidence.json", "label": "场景机制实测与对照记录"})
    network = _read_log(dynamic, evidence, "network_log.json", missing)
    entries = network.get("entries") if isinstance(network, dict) else network
    requests = []
    if isinstance(entries, list):
        available.append({"name": "network_log.json", "label": "真实浏览器网络响应记录"})
        for item in entries:
            if (
                isinstance(item, dict)
                and str(item.get("method", "")).upper() == "POST"
                and _matches_target(item.get("url"), target, multistep)
            ):
                requests.append(
                    {
                        "method": "POST",
                        "url": _public_url(item["url"]),
                        "status": item.get("status"),
                        "timestamp": _time(item.get("timestamp")),
                        "resource_type": item.get("resource_type"),
                    }
                )
    elif network is not None:
        missing.append("network_log.json 缺少有效 entries 列表。")
    documents_payload = _read_log(dynamic, evidence, "key_documents.json", missing)
    entries = documents_payload.get("documents") if isinstance(documents_payload, dict) else None
    documents = []
    if isinstance(entries, list):
        available.append({"name": "key_documents.json", "label": "关键文档响应与嵌入策略"})
        for item in entries:
            if (
                isinstance(item, dict)
                and item.get("phase") in {"framing", "click"}
                and _matches_target(item.get("url"), target, multistep)
            ):
                documents.append(
                    {
                        "url": _public_url(item["url"]),
                        "status": item.get("status"),
                        "phase": item["phase"],
                        "timestamp": _time(item.get("timestamp")),
                        "headers": _public(_dict(item.get("headers"))),
                    }
                )
    elif documents_payload is not None:
        missing.append("key_documents.json 缺少有效 documents 列表。")
    payload = _public(
        {
            "report_id": _get(report, "run_id"),
            "target_url": _public_url(target),
            "source_files": [item["name"] for item in available],
            "business": business,
            "requests": requests,
            "documents": documents,
            "timeline": [
                {
                    key: value
                    for key, value in event.items()
                    if key in {"id", "phase", "kind", "timestamp", "title", "details", "screenshot"}
                }
                for event in dynamic.get("timeline") or []
                if isinstance(event, dict)
            ],
            "steps": _dict(dynamic.get("clickjacking")).get("steps") or [],
            "scenario_evidence": scenario_evidence,
            "missing": missing,
        }
    )
    encoded = base64.b64encode(json.dumps(payload, ensure_ascii=False, indent=2).encode()).decode()
    return {
        "business": payload["business"],
        "requests": payload["requests"],
        "documents": payload["documents"],
        "timeline": payload["timeline"],
        "steps": payload["steps"],
        "scenario_evidence": payload["scenario_evidence"],
        "available_evidence": available,
        "missing": missing,
        "download_uri": f"data:application/json;base64,{encoded}",
        "download_filename": f"evidence-{_get(report, 'run_id', 'unknown')}.json",
    }
