"""Configuration before/after comparison (round-3 §3).

Reads two existing combined reports for the same target/account/browser,
diffs their verdicts, headers, business deltas and defense snapshots, and
renders a side-by-side summary (Markdown + HTML-ready data). Old report
JSON without newer fields still loads — missing values show as "—".
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load_report(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _get(d: dict[str, Any], *keys: str) -> Any:
    value: Any = d
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _label(value: Any) -> str:
    return "—" if value is None or value == "" else str(value)


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Build the comparison payload from two report dicts."""

    def framing(report: dict[str, Any], which: str) -> Any:
        return _get(report, "consistency", f"{which}_framing")

    def triggered(report: dict[str, Any]) -> Any:
        return _get(report, "overall", "clickjacking_triggered")

    def verdict(report: dict[str, Any]) -> Any:
        return _get(report, "overall", "verdict")

    def defense(report: dict[str, Any]) -> Any:
        return _get(report, "run_conditions", "defense_before") or _get(
            report, "run_conditions", "defense_after"
        )

    def headers(report: dict[str, Any]) -> dict[str, list[str]]:
        return _get(report, "static", "headers") or {}

    def xfo(report: dict[str, Any]) -> str:
        values = headers(report).get("x-frame-options") or []
        return ", ".join(values) if values else "—"

    def csp(report: dict[str, Any]) -> str:
        values = headers(report).get("content-security-policy") or []
        return " | ".join(values) if values else "—"

    def delta(report: dict[str, Any]) -> dict[str, Any]:
        return _get(report, "dynamic", "clickjacking", "business_delta") or {}

    before_defense = defense(before)
    after_defense = defense(after)
    rows = [
        {"item": "防御配置", "before": _label(before_defense), "after": _label(after_defense)},
        {"item": "X-Frame-Options", "before": _label(xfo(before)), "after": _label(xfo(after))},
        {"item": "CSP frame-ancestors", "before": _label(csp(before)), "after": _label(csp(after))},
        {
            "item": "静态嵌入判定",
            "before": _label(framing(before, "static")),
            "after": _label(framing(after, "static")),
        },
        {
            "item": "动态嵌入判定",
            "before": _label(framing(before, "dynamic")),
            "after": _label(framing(after, "dynamic")),
        },
        {
            "item": "诱导点击触发敏感操作",
            "before": _label(triggered(before)),
            "after": _label(triggered(after)),
        },
        {
            "item": "总体结论",
            "before": f"{_label(verdict(before))}（{_label(_get(before, 'overall', 'label'))}）",
            "after": f"{_label(verdict(after))}（{_label(_get(after, 'overall', 'label'))}）",
        },
    ]

    differences = [row["item"] for row in rows if row["before"] != row["after"]]
    return {
        "before": {
            "run_id": _label(_get(before, "run_id")),
            "target": _label(_get(before, "target_url")),
            "defense": _label(before_defense),
            "created_at": _label(_get(before, "created_at")),
        },
        "after": {
            "run_id": _label(_get(after, "run_id")),
            "target": _label(_get(after, "target_url")),
            "defense": _label(after_defense),
            "created_at": _label(_get(after, "created_at")),
        },
        "rows": rows,
        "differences": differences,
        "same_target": _get(before, "target_url") == _get(after, "target_url"),
    }


def compare_files(before_path: Path, after_path: Path) -> dict[str, Any]:
    return compare_reports(_load_report(before_path), _load_report(after_path))


def comparison_markdown(comparison: dict[str, Any]) -> str:
    lines = ["# 配置前后对照摘要", ""]
    before = comparison["before"]
    after = comparison["after"]
    lines.append(f"- 对照前报告：`{before['run_id']}`（防御：{before['defense']}）")
    lines.append(f"- 对照后报告：`{after['run_id']}`（防御：{after['defense']}）")
    lines.append(f"- 目标一致：{'✅' if comparison['same_target'] else '❌ 两份报告目标不同'}")
    lines.append("")
    lines.append("| 对照项 | 前 | 后 |")
    lines.append("|---|---|---|")
    for row in comparison["rows"]:
        lines.append(f"| {row['item']} | {row['before']} | {row['after']} |")
    lines.append("")
    if comparison["differences"]:
        lines.append(f"变化项：{'、'.join(comparison['differences'])}")
    else:
        lines.append("两项配置在所有对照项上完全一致。")
    lines.append("")
    return "\n".join(lines)
