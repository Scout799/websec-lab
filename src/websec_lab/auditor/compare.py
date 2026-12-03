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
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from websec_lab.auditor.scenario_analysis import analyze_scenario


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
    if value is None or value == "":
        return "—"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _target_key(url: Any) -> str | None:
    """Remove only the per-run signal marker, retaining business parameters."""

    if not isinstance(url, str) or not url:
        return None
    parts = urlsplit(url)
    query = [
        (name, value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
        if name != "lab_run"
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _browser(report: dict[str, Any]) -> dict[str, Any] | None:
    browser = _get(report, "run_conditions", "browser") or _get(report, "dynamic", "browser")
    if not isinstance(browser, dict) or not browser.get("version"):
        return None
    version = str(browser["version"]).strip()
    channel = str(browser.get("channel") or "").casefold().strip()
    name = str(browser.get("name") or "").casefold().replace("-", " ").strip()
    aliases = {
        "chrome": "chrome",
        "google chrome": "chrome",
        "msedge": "msedge",
        "edge": "msedge",
        "microsoft edge": "msedge",
        "firefox": "firefox",
        "mozilla firefox": "firefox",
        "playwright firefox": "firefox",
    }
    if not channel:
        channel = aliases.get(name, "")
    if not channel and browser.get("engine") == "firefox":
        channel = "firefox"
    if channel:
        return {"channel": channel, "version": version}
    if name:
        return {"name": name, "version": version}
    # A Chromium engine alone does not identify Chrome versus Edge. Older
    # reports without that identity remain unconfirmed for browser comparison.
    return None


def _condition_values(report: dict[str, Any]) -> dict[str, Any]:
    source = _get(report, "run_conditions", "actual_probe_origin") or _get(
        report, "dynamic", "probe_origin"
    )
    if not source:
        source = _get(report, "consistency", "observed_ancestors") or None
    if isinstance(source, list) and len(source) == 1:
        source = source[0]
    return {
        "target": _target_key(report.get("target_url")),
        "account": _get(report, "run_conditions", "account")
        or _get(report, "dynamic", "login", "username"),
        "source": source,
        "browser": _browser(report),
        "viewport": _get(report, "run_conditions", "viewport")
        or _get(report, "dynamic", "viewport"),
        "kind": _get(report, "run_conditions", "kind"),
        "scenario": _get(report, "run_conditions", "scenario"),
        "click_requested": _get(report, "run_conditions", "click_requested"),
    }


def _screenshots(report: dict[str, Any]) -> list[dict[str, str]]:
    evidence = report.get("evidence") or {}
    return [
        {"name": name, "path": str(evidence[name])}
        for name in (
            "framing_probe.png",
            "hijack_points.png",
            "clickjacking_before.png",
            "clickjacking_after.png",
            "cursor_control.png",
            "cursor_defense.png",
        )
        if evidence.get(name)
    ]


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
    before_conditions = _condition_values(before)
    after_conditions = _condition_values(after)
    conditions = []
    warnings = []
    condition_labels = [
        ("target", "目标页面"),
        ("account", "账号"),
        ("source", "实际嵌入来源"),
        ("browser", "浏览器及版本"),
        ("viewport", "视口"),
    ]
    for key, item in (
        ("kind", "运行类别"),
        ("scenario", "验证场景"),
        ("click_requested", "点击验证选项"),
    ):
        if before_conditions[key] is not None or after_conditions[key] is not None:
            condition_labels.append((key, item))
    for key, item in condition_labels:
        left, right = before_conditions[key], after_conditions[key]
        status = "match"
        if left is None or right is None:
            status = "unknown"
            warnings.append(f"{item}条件缺失，无法确认两次运行是否一致。")
        elif left != right:
            status = "mismatch"
            warnings.append(f"两次运行的{item}不同，结果差异可能受到该条件影响。")
        conditions.append(
            {
                "key": key,
                "item": item,
                "before": _label(left),
                "after": _label(right),
                "status": status,
            }
        )
    statuses = {condition["status"] for condition in conditions}
    comparable: bool | None = True
    if "mismatch" in statuses:
        comparable = False
    elif "unknown" in statuses:
        comparable = None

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
            "item": "嵌入会话状态",
            "before": _label(_get(before, "overall", "session_status")),
            "after": _label(_get(after, "overall", "session_status")),
        },
        {
            "item": "余额差值（分）",
            "before": _label(delta(before).get("balance_delta_cents")),
            "after": _label(delta(after).get("balance_delta_cents")),
        },
        {
            "item": "新增交易记录",
            "before": _label(delta(before).get("new_transfers")),
            "after": _label(delta(after).get("new_transfers")),
        },
        {
            "item": "新增授权记录",
            "before": _label(delta(before).get("new_grants")),
            "after": _label(delta(after).get("new_grants")),
        },
        {
            "item": "本次业务归因",
            "before": _label(delta(before).get("attribution_basis")),
            "after": _label(delta(after).get("attribution_basis")),
        },
        {
            "item": "关联本次运行的交易",
            "before": _label(delta(before).get("attributed_transfers")),
            "after": _label(delta(after).get("attributed_transfers")),
        },
        {
            "item": "关联本次运行的授权",
            "before": _label(delta(before).get("attributed_grants")),
            "after": _label(delta(after).get("attributed_grants")),
        },
        {
            "item": "总体结论",
            "before": f"{_label(verdict(before))}（{_label(_get(before, 'overall', 'label'))}）",
            "after": f"{_label(verdict(after))}（{_label(_get(after, 'overall', 'label'))}）",
        },
    ]

    views = [analyze_scenario(report) for report in (before, after)]
    if all(view["scenario"] == "cursor" for view in views):
        retained = {"防御配置", "X-Frame-Options", "CSP frame-ancestors"}
        rows = [row for row in rows if row["item"] in retained] + [
            {
                "item": "嵌入策略适用性",
                "before": "不适用（同页 CSS 光标交互）",
                "after": "不适用（同页 CSS 光标交互）",
            },
            {
                "item": "光标错位的原生命中",
                "before": "已核验错位" if views[0]["interaction_verified"] else "未核验错位",
                "after": "已核验错位" if views[1]["interaction_verified"] else "未核验错位",
            },
            {
                "item": "恢复真实光标对照",
                "before": (
                    "已核验修正"
                    if views[0]["cursor_defense"]["correction_verified"] is True
                    else "未核验或未记录"
                ),
                "after": (
                    "已核验修正"
                    if views[1]["cursor_defense"]["correction_verified"] is True
                    else "未核验或未记录"
                ),
            },
            {
                "item": "资金业务验证",
                "before": "不适用（本演示不执行转账）",
                "after": "不适用（本演示不执行转账）",
            },
        ]
    differences = [row["item"] for row in rows if row["before"] != row["after"]]
    return {
        "before": {
            "run_id": _label(_get(before, "run_id")),
            "target": _label(_get(before, "target_url")),
            "defense": _label(before_defense),
            "created_at": _label(_get(before, "created_at")),
            "business_delta": delta(before),
            "session_status": _get(before, "overall", "session_status"),
            "screenshots": _screenshots(before),
        },
        "after": {
            "run_id": _label(_get(after, "run_id")),
            "target": _label(_get(after, "target_url")),
            "defense": _label(after_defense),
            "created_at": _label(_get(after, "created_at")),
            "business_delta": delta(after),
            "session_status": _get(after, "overall", "session_status"),
            "screenshots": _screenshots(after),
        },
        "rows": rows,
        "differences": differences,
        "same_target": (
            None
            if before_conditions["target"] is None or after_conditions["target"] is None
            else before_conditions["target"] == after_conditions["target"]
        ),
        "conditions": conditions,
        "comparable": comparable,
        "warnings": warnings,
    }


def compare_files(before_path: Path, after_path: Path) -> dict[str, Any]:
    return compare_reports(_load_report(before_path), _load_report(after_path))


def comparison_markdown(comparison: dict[str, Any]) -> str:
    lines = ["# 配置前后对照摘要", ""]
    before = comparison["before"]
    after = comparison["after"]
    lines.append(f"- 对照前报告：`{before['run_id']}`（防御：{before['defense']}）")
    lines.append(f"- 对照后报告：`{after['run_id']}`（防御：{after['defense']}）")
    target_status = {True: "一致", False: "两份报告目标不同", None: "缺少目标信息"}
    lines.append(f"- 目标页面：{target_status[comparison['same_target']]}")
    lines.append("")
    for warning in comparison.get("warnings", []):
        lines.append(f"- {warning}")
    lines.append("")
    lines.append("| 运行条件 | 前 | 后 | 状态 |")
    lines.append("|---|---|---|---|")
    for condition in comparison.get("conditions", []):
        lines.append(
            f"| {condition['item']} | {_markdown_cell(condition['before'])} | "
            f"{_markdown_cell(condition['after'])} | {condition['status']} |"
        )
    lines.append("")
    lines.append("| 对照项 | 前 | 后 |")
    lines.append("|---|---|---|")
    for row in comparison["rows"]:
        lines.append(
            f"| {row['item']} | {_markdown_cell(row['before'])} | "
            f"{_markdown_cell(row['after'])} |"
        )
    lines.append("")
    if comparison["differences"]:
        lines.append(f"变化项：{'、'.join(comparison['differences'])}")
    else:
        lines.append("两项配置在所有对照项上完全一致。")
    lines.append("")
    return "\n".join(lines)


def _markdown_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
