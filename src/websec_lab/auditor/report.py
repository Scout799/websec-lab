"""Combined audit reports merging static (M6) and dynamic (M7) results (M8).

One call runs both analyzers against the same target, computes the
static/dynamic consistency verdict, and renders JSON / Markdown / HTML
deliverables. The HTML report is self-contained: screenshots are embedded
as base64 so a single file can be attached to the course report or opened
anywhere as evidence.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from websec_lab.auditor.analyzer import AnalysisResult, analyze_response
from websec_lab.auditor.diagnosis import diagnose_report
from websec_lab.auditor.dynamic.models import DynamicAuditResult
from websec_lab.auditor.dynamic.runner import (
    DynamicAuditConfig,
    LoginConfig,
    StateCheckConfig,
    run_dynamic_audit,
)
from websec_lab.auditor.evidence import build_evidence_view
from websec_lab.auditor.fetch import fetch_response
from websec_lab.auditor.headers import HeaderMap
from websec_lab.auditor.origins import parse_origin
from websec_lab.auditor.scenario_analysis import (
    analyze_scenario,
    cursor_misdirection_verified,
    window_isolation_verified,
)
from websec_lab.auditor.scenarios import SCENARIOS
from websec_lab.transport import local_get

VERDICT_LABELS = {
    "vulnerable": "已触发敏感操作",
    "protected": "浏览器已阻止嵌入",
    "partial": "嵌入成功，未触发敏感操作",
    "embeddable": "嵌入成功，待验证业务影响",
    "inconclusive": "结果待确认",
    "interaction_hijacked": "已验证光标错位点击",
    "interaction_observed": "已记录光标对照结果",
    "framing_observed": "已完成嵌入检测",
    "window_observed": "已记录双窗口操作",
    "window_isolated": "已观察到窗口联系隔离",
}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _public_analysis(analysis: dict[str, object]) -> dict[str, object]:
    """Keep policy attributes while omitting response cookie credentials."""

    result = deepcopy(analysis)
    for name in list(result.get("headers") or {}):
        if name.lower() in {"set-cookie", "cookie", "authorization", "proxy-authorization"}:
            result["headers"][name] = ["[redacted]"]
    for cookie in result.get("cookies") or []:
        raw = str(cookie.get("raw") or "")
        pair, separator, attributes = raw.partition(";")
        cookie["raw"] = f"{pair.partition('=')[0]}=[redacted]{separator}{attributes}"
    return result


@dataclass(slots=True)
class CombinedReport:
    run_id: str
    target_url: str
    created_at: str = field(default_factory=_utc_now)
    static: dict[str, object] = field(default_factory=dict)
    probe_static: dict[str, object] = field(default_factory=dict)
    dynamic: dict[str, object] | None = None
    consistency: dict[str, object] = field(default_factory=dict)
    overall: dict[str, object] = field(default_factory=dict)
    evidence: dict[str, str] = field(default_factory=dict)  # name -> path
    signals: dict[str, object] = field(default_factory=dict)
    run_conditions: dict[str, object] = field(default_factory=dict)
    diagnosis: dict[str, object] = field(default_factory=dict)
    scenario_analysis: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        payload = {
            "run_id": self.run_id,
            "target_url": self.target_url,
            "created_at": self.created_at,
            "run_conditions": dict(self.run_conditions),
            "static": _public_analysis(self.static),
            "probe_static": _public_analysis(self.probe_static),
            "dynamic": self.dynamic,
            "consistency": dict(self.consistency),
            "overall": dict(self.overall),
            "evidence": dict(self.evidence),
            "signals": self.signals,
        }
        payload["diagnosis"] = dict(self.diagnosis) if self.diagnosis else diagnose_report(payload)
        payload["scenario_analysis"] = (
            dict(self.scenario_analysis) if self.scenario_analysis else analyze_scenario(payload)
        )
        return payload


def _static_framing_verdict(static: AnalysisResult) -> str | None:
    if not static.decisions:
        return None
    return "allowed" if static.decisions[0].allowed else "blocked"


def _compute_consistency(
    static_verdict: str | None, dynamic_verdict: str | None
) -> dict[str, object]:
    if static_verdict not in {"allowed", "blocked"} or dynamic_verdict not in {
        "allowed",
        "blocked",
    }:
        agree = None
    else:
        agree = static_verdict == dynamic_verdict
    return {
        "static_framing": static_verdict,
        "dynamic_framing": dynamic_verdict,
        "agree": agree,
        "note": (
            "静态响应头判定与真实浏览器嵌入行为一致"
            if agree
            else (
                "静态与动态判定不一致，需要人工核查（例如 Report-Only 或依赖会话的行为差异）"
                if agree is False
                else "缺少一侧结果，无法比对"
            )
        ),
    }


def _overall_verdict(
    static_verdict: str | None,
    dynamic_verdict: str | None,
    click_triggered: bool | None,
) -> str:
    if click_triggered is True:
        return "vulnerable"
    if dynamic_verdict == "blocked":
        return "protected"
    if click_triggered is False and dynamic_verdict == "allowed":
        return "partial"
    if dynamic_verdict == "allowed":
        return "embeddable"
    # A static prediction alone cannot prove either exploitability or protection.
    return "inconclusive"


def run_combined_audit(
    target_url: str,
    ancestors: list[str],
    click: bool = False,
    login: LoginConfig | None = None,
    state_check: StateCheckConfig | None = None,
    browser_channel: str = "chrome",
    viewport_profile: str = "desktop",
    evidence_root: Path | None = None,
    poll_timeout_s: float = 10.0,
    harness_port: int = 0,
    probe_origin: str | None = None,
    scenario: str = "overlay",
    progress: Callable[[str], None] | None = None,
    collect_signals: bool | None = None,
    trace: bool = False,
) -> CombinedReport:
    """Run static + dynamic audits on one target and merge the evidence."""

    run_id = uuid.uuid4().hex[:12]
    report = CombinedReport(run_id=run_id, target_url=target_url)

    # ---- static pass (M6) ----
    if progress is not None:
        progress("static")
    fetched = fetch_response(target_url)
    static_result = analyze_response(
        headers=fetched.headers,
        set_cookies=fetched.set_cookies,
        target_url=target_url,
        ancestors=ancestors,
        redirect_chain=fetched.redirect_chain,
        final_url=fetched.final_url,
    )
    report.static = static_result.as_dict()

    static_verdict = _static_framing_verdict(static_result)

    # ---- dynamic pass (M7) ----
    dynamic_result: DynamicAuditResult | None = None
    try:
        config = DynamicAuditConfig(
            target_url=target_url,
            clickjacking=click,
            login=login,
            state_check=state_check,
            browser_channel=browser_channel,
            viewport_profile=viewport_profile,
            poll_timeout_s=poll_timeout_s,
            harness_port=harness_port,
            probe_origin=probe_origin,
            scenario=scenario,
            progress=progress,
            trace=trace,
        )
        if evidence_root is not None:
            config.evidence_root = evidence_root
        dynamic_result = run_dynamic_audit(config)
        report.dynamic = dynamic_result.as_dict()
    except Exception as exc:  # noqa: BLE001 - dynamic audit is best-effort here
        report.dynamic = {"errors": [repr(exc)]}

    dynamic_verdict = None
    click_triggered: bool | None = None
    if dynamic_result is not None:
        if dynamic_result.framing is not None:
            dynamic_verdict = dynamic_result.framing.verdict
        if dynamic_result.clickjacking is not None:
            click_triggered = dynamic_result.clickjacking.sensitive_action_triggered

    # Retain the caller's requested chain in `static`, but compare the browser
    # only with a prediction for its ACTUAL origin and document response.
    probe_verdict = None
    probe_origin = dynamic_result.probe_origin if dynamic_result is not None else None
    response_basis = "unavailable"
    if probe_origin and dynamic_result.framing is not None:
        response = dynamic_result.framing.signals.get("document_response")
        if response:
            observed_url = str(response["url"])
            observed_headers = HeaderMap(response["headers"])
            observed_cookies = tuple(observed_headers.getlist("set-cookie"))
            response_basis = "browser_document_response"
        else:
            observed_url = fetched.final_url
            observed_headers = fetched.headers
            observed_cookies = fetched.set_cookies
            response_basis = "unauthenticated_http_fetch"
        probe_analysis = analyze_response(
            headers=observed_headers,
            set_cookies=observed_cookies,
            target_url=target_url,
            ancestors=[probe_origin],
            final_url=observed_url,
        )
        report.probe_static = probe_analysis.as_dict()
        probe_verdict = _static_framing_verdict(probe_analysis)

    report.consistency = _compute_consistency(probe_verdict, dynamic_verdict)
    requested_chain = [str(parse_origin(origin)) for origin in ancestors]
    observed_chain = [str(parse_origin(probe_origin))] if probe_origin else []
    report.consistency.update(
        requested_ancestors=requested_chain,
        observed_ancestors=observed_chain,
        requested_static_framing=static_verdict,
        source_matches_request=requested_chain == observed_chain,
        response_basis=response_basis,
    )
    if response_basis != "browser_document_response":
        report.consistency["agree"] = None
        report.consistency["note"] = "未取得浏览器文档响应，静态预测仅供参考，未确认一致性"
    errors = (report.dynamic or {}).get("errors") or []
    if errors:
        report.consistency["agree"] = None
        report.consistency["note"] = "动态审计未完整完成，不能确认一致性"
    verdict = (
        "inconclusive"
        if errors
        else _overall_verdict(probe_verdict, dynamic_verdict, click_triggered)
    )
    scenario_observations = (report.dynamic or {}).get("scenario_evidence") or {}
    if not scenario_observations:
        scenario_observations = ((report.dynamic or {}).get("clickjacking") or {}).get(
            "scenario_evidence"
        ) or {}
    if scenario == "cursor":
        click_triggered = None
        verdict = (
            "inconclusive"
            if errors
            else (
                "interaction_hijacked"
                if cursor_misdirection_verified(scenario_observations)
                else (
                    "interaction_observed"
                    if scenario_observations.get("executed") is True
                    else "inconclusive"
                )
            )
        )
    elif scenario == "probe":
        click_triggered = None
        verdict = (
            "framing_observed"
            if not errors and dynamic_verdict in {"allowed", "blocked"}
            else "inconclusive"
        )
    elif scenario == "window":
        # Frame headers do not protect a top-level window. Keep that background
        # observation separate from this scenario's actual operation outcome.
        verdict = (
            "inconclusive"
            if errors
            else (
                "vulnerable"
                if click_triggered is True
                else (
                    "window_isolated"
                    if window_isolation_verified(scenario_observations)
                    else (
                        "window_observed"
                        if scenario_observations.get("executed") is True
                        else "inconclusive"
                    )
                )
            )
        )
    if scenario in {"cursor", "window"}:
        report.consistency["agree"] = None
        report.consistency["note"] = "此场景不通过普通 iframe 完成操作，嵌入策略作为环境信息。"
    session_status = None
    if dynamic_result is not None:
        session_status = dynamic_result.session_status
        if dynamic_result.probe_unavailable_reason:
            session_status = "unconfirmed"
    report.overall = {
        "verdict": verdict,
        "label": VERDICT_LABELS[verdict],
        "static_risk": static_result.risk,
        "clickjacking_triggered": click_triggered,
        "session_status": session_status,
        "scope": "仅针对报告中的实际来源、浏览器及本次测试操作，不代表所有攻击均已排除",
        "business_applicable": SCENARIOS.get(scenario, {}).get("requires_business", True),
        "embedding_applicable": scenario not in {"cursor", "window"},
    }
    # Round-1 §1: the report header carries the complete run conditions.
    report.run_conditions = {
        "target_url": target_url,
        "kind": (
            "interaction"
            if scenario == "cursor"
            else "framing" if scenario == "probe" else "attack"
        ),
        "scenario": scenario,
        "click_requested": click,
        "trace_requested": trace,
        "final_url": (
            dynamic_result.final_url if dynamic_result is not None else fetched.final_url
        ),
        "final_url_stage": dynamic_result.final_url_stage if dynamic_result is not None else None,
        "login_final_url": dynamic_result.login.final_url if dynamic_result is not None else None,
        "requested_ancestor": ancestors[0] if ancestors else None,
        "actual_probe_origin": probe_origin,
        "source_matches_request": (
            None
            if probe_origin is None or not ancestors
            else parse_origin(probe_origin) == parse_origin(ancestors[0])
        ),
        "browser": dict(dynamic_result.browser) if dynamic_result is not None else None,
        "viewport": dict(dynamic_result.viewport) if dynamic_result is not None else None,
        "account": login.username if login is not None else None,
        "defense_before": dynamic_result.defense_before if dynamic_result is not None else None,
        "defense_after": dynamic_result.defense_after if dynamic_result is not None else None,
        "probe_unavailable_reason": (
            dynamic_result.probe_unavailable_reason if dynamic_result is not None else None
        ),
    }

    if dynamic_result is not None and dynamic_result.evidence_dir:
        for name in (
            "framing_probe.png",
            "clickjacking_before.png",
            "clickjacking_after.png",
            "hijack_points.png",
            "cursor_control.png",
            "cursor_defense.png",
            "console_log.json",
            "result.json",
        ):
            candidate = Path(dynamic_result.evidence_dir) / name
            if candidate.exists():
                report.evidence[name] = str(candidate)

    # Round-3 §2: dual-channel collection state, four distinct values.
    marker = parse_qs(urlsplit(target_url).query).get("lab_run", [""])[0]
    if collect_signals is False or not marker or state_check is None:
        report.signals = {"collection_status": "not_collected"}
    else:
        try:
            response = local_get(
                f"{state_check.victim_origin}/telemetry/runs/{marker}",
                headers={"X-Websec-Test-Token": state_check.token},
                timeout=5,
            )
            response.raise_for_status()
            payload = response.json()
            events = payload.get("events")
            if not isinstance(events, list):
                raise ValueError("信号接口返回的 events 格式不正确")
            payload["event_count"] = len(events)
            payload["collection_status"] = "collected" if events else "collected_empty"
            payload["run_marker"] = marker
            report.signals = payload
        except Exception as exc:
            report.signals = {
                "collection_status": "failed",
                "error": str(exc)[:300],
            }
    if progress is not None:
        progress("report")
    return report


# ---------------------------------------------------------------------------
# writers
# ---------------------------------------------------------------------------


def write_json_report(report: CombinedReport, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.as_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_markdown_report(report: CombinedReport, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    static = report.static
    dynamic = report.dynamic or {}
    overall = report.overall
    consistency = report.consistency

    lines: list[str] = []
    lines.append("# WebSec 点击劫持审计报告")
    lines.append("")
    lines.append(f"- 运行编号：`{report.run_id}`")
    lines.append(f"- 目标：`{report.target_url}`")
    lines.append(f"- 生成时间：{report.created_at}")
    lines.append(
        f"- **总体结论：{overall.get('label', '-')}（verdict: {overall.get('verdict')}）**"
    )
    if overall.get("static_risk"):
        risk = overall["static_risk"]
        lines.append(f"- 静态风险评分：**{risk.get('score')}（{risk.get('grade')}）**")
    lines.append("")

    conditions = report.run_conditions
    if conditions:
        lines.append("## 本次运行条件")
        lines.append("")

        lines.append(f"- 目标 URL：`{conditions.get('target_url')}`")
        lines.append(f"- 实际最终 URL：`{conditions.get('final_url') or '—'}`")
        lines.append(f"- 最终地址检查阶段：{conditions.get('final_url_stage') or '—'}")
        lines.append(f"- 登录最终地址：`{conditions.get('login_final_url') or '—'}`")
        lines.append(f"- 请求嵌入来源：`{conditions.get('requested_ancestor') or '—'}`")
        lines.append(f"- 实际测试来源：`{conditions.get('actual_probe_origin') or '—'}`")
        match = conditions.get("source_matches_request")
        if match is None:
            lines.append("- 来源一致：—（未指定来源，由审计器提供探针）")
        elif match:
            lines.append("- 来源一致：✅ 一致")
        else:
            lines.append("- 来源一致：❌ 不一致")
        if conditions.get("probe_unavailable_reason"):
            lines.append(f"- 来源未完成验证：{conditions['probe_unavailable_reason']}")
        if conditions.get("browser"):
            browser = conditions["browser"]
            lines.append(
                f"- 浏览器：{browser.get('name')} {browser.get('version') or ''}"
                f"（{browser.get('engine')}）"
            )
        if conditions.get("viewport"):
            viewport = conditions["viewport"]
            lines.append(
                f"- 视口：{viewport.get('profile')}"
                f"（{viewport.get('width')}×{viewport.get('height')}）"
            )
        if conditions.get("account"):
            lines.append(f"- 测试账号：{conditions['account']}")
        if conditions.get("defense_before"):
            lines.append(
                f"- 防御配置：开始 {conditions.get('defense_before')}"
                f" → 结束 {conditions.get('defense_after')}"
            )
        lines.append("")

    scenario_view = analyze_scenario(report)
    lines.extend(
        [
            "## 场景专项分析",
            "",
            f"- 场景：{scenario_view['label']}",
            f"- 实现方式：{scenario_view['mechanism']}",
            f"- 输入方式：{scenario_view['input_label']}",
            f"- 执行页面：{scenario_view.get('source_url') or '未记录'}",
            f"- 观察结论：{scenario_view['conclusion']}",
            "",
        ]
    )
    for check in scenario_view["checks"]:
        lines.append(f"- {check['label']}：{check['status_label']}。{check['detail']}")
    for measurement in scenario_view["metrics"]:
        lines.append(f"- {measurement['label']}：{measurement['value']}")
    if scenario_view.get("cursor_defense"):
        pointer = scenario_view["cursor_defense"]
        correction = (
            "已核验：恢复系统光标、隐藏假光标后，原生点击命中领取按钮"
            if pointer["correction_verified"] is True
            else (
                "已保存观察，尚未满足核验条件"
                if pointer["correction_recorded"]
                else "旧报告未记录此项，需重新运行光标审计"
            )
        )
        lines.extend(
            [
                "",
                "### 光标策略适用性与修正对照",
                "",
                f"- 目标服务防御（环境记录）：{pointer['profile_before'] or '未记录'}"
                f" → {pointer['profile_after'] or '未记录'}",
                f"- 策略适用性：{pointer['explanation']}",
                f"- 真实光标修正：{correction}",
                f"- 解释范围：{pointer['scope']}",
                "",
            ]
        )
    if scenario_view["steps"]:
        lines.extend(
            ["", "| 步骤 | 实际目标 | 输入 | 可信原生事件 | 命中一致 |", "|---|---|---|---|---|"]
        )
        for step in scenario_view["steps"]:
            lines.append(
                f"| {step['index']} | {step.get('target_url') or '未记录'} | "
                f"{step.get('input_kind') or '未记录'} | {step.get('trusted')} | "
                f"{step.get('hit_match')} |"
            )
    lines.append("")

    lines.append("## 三类结果")
    lines.append("")
    session_status = overall.get("session_status")
    session_label = {
        "logged_in": "已登录",
        "login_failed": "登录失败",
        "login_page_embedded": "嵌入显示登录页（未获得会话）",
        "unconfirmed": "无法确认",
        "not_attempted": "未执行",
    }.get(str(session_status), "未知")
    click_payload = dynamic.get("clickjacking") or {}
    triggered = click_payload.get("sensitive_action_triggered")
    business_label = (
        "触发"
        if triggered
        else (
            "未触发"
            if triggered is False
            else "未知（已点击）" if click_payload.get("clicked") else "未执行"
        )
    )
    if not SCENARIOS.get(scenario_view["scenario"], {}).get("requires_business", True):
        business_label = (
            "不适用（交互验证）" if scenario_view["mode"] == "interaction" else "不执行业务操作"
        )
    lines.append("| 嵌入（静态） | 嵌入（动态） | 会话 | 业务验证 |")
    lines.append("|---|---|---|---|")
    lines.append(
        f"| {consistency.get('static_framing') or '—'} "
        f"| {consistency.get('dynamic_framing') or '—'} "
        f"| {session_label} | {business_label} |"
    )
    lines.append("")
    delta = click_payload.get("business_delta")
    if delta:
        lines.append("### 业务状态变化（本次验证窗口）")
        lines.append("")
        lines.append(f"- {delta.get('note', '')}")
        lines.append(f"- 余额变化：{delta.get('balance_delta_cents')} 分")
        for item in delta.get("new_transfers") or []:
            lines.append(
                f"- 新增转账：记录 #{item.get('id')} · "
                f"{(item.get('amount_cents') or 0) / 100:.2f} 元 → {item.get('recipient')}"
            )
        for item in delta.get("new_grants") or []:
            grant_line = (
                f"- 新增授权：记录 #{item.get('id')} · "
                f"{item.get('client_name')} · {item.get('scope')}"
            )
            lines.append(grant_line)
        if delta.get("attribution_basis") == "audit_run_id":
            lines.append(f"- 归因编号：`{delta.get('audit_run_id')}`")
            lines.append(
                f"- 本次关联转账 {len(delta.get('attributed_transfers') or [])} 笔，"
                f"关联授权 {len(delta.get('attributed_grants') or [])} 项。"
            )
            lines.append(
                f"- 同期未关联转账 {len(delta.get('unrelated_transfers') or [])} 笔，"
                f"未关联授权 {len(delta.get('unrelated_grants') or [])} 项。"
            )
        else:
            lines.append("- 归因依据：旧版隔离验证窗口，未提供操作关联编号。")
        lines.append("")

    explanation = diagnose_report(report)
    lines.extend(["## 结果原因", "", f"- {explanation['label']}", ""])
    lines.extend(f"- {item}" for item in explanation.get("explanations", []))
    lines.append(f"- 下一步：{explanation.get('next_action', '')}")
    lines.append("")
    lines.append("## 静态 / 动态一致性")
    lines.append("")
    lines.append("| 静态判定 | 动态判定 | 一致 |")
    lines.append("|---|---|---|")
    agree = consistency.get("agree")
    agree_text = {"true": "✅", "false": "❌"}.get(str(agree).lower(), "—")
    lines.append(
        f"| {consistency.get('static_framing') or '-'} "
        f"| {consistency.get('dynamic_framing') or '-'} | {agree_text} |"
    )
    lines.append("")
    lines.append(f"> {consistency.get('note', '')}")
    lines.append(f"- 请求的祖先链：{consistency.get('requested_ancestors', [])}")
    lines.append(f"- 实际测试祖先链：{consistency.get('observed_ancestors', [])}")
    lines.append(f"- 对照响应来源：{consistency.get('response_basis', 'unavailable')}")
    lines.append(f"- 结论范围：{overall.get('scope', '')}")
    lines.append("")

    lines.append("## 动态验证结果")
    lines.append("")
    framing = dynamic.get("framing")
    if framing:
        lines.append(
            f"- 嵌入判定：**{framing.get('verdict')}**"
            f"（阻断机制：{', '.join(framing.get('blocked_by') or []) or '-'}）"
        )
    click = dynamic.get("clickjacking")
    if click:
        triggered = click.get("sensitive_action_triggered")
        lines.append(
            f"- 坐标点击验证：敏感操作被触发 = "
            f"**{'是 ⚠️' if triggered else '否' if triggered is False else '未执行'}**"
            f"（点击后观察到 iframe 重载：{'是' if click.get('iframe_reloaded') else '否'}）"
        )
    for error in dynamic.get("errors") or []:
        lines.append(f"- 动态审计错误：{error}")
    for warning in dynamic.get("warnings") or []:
        lines.append(f"- 附加检查警告：{warning}")
    if not framing and not click and not dynamic.get("errors"):
        lines.append("未取得动态审计结果。")
    lines.append("")

    if report.signals.get("analysis"):
        analysis = report.signals["analysis"]
        lines.extend(
            [
                "## 双通道观察",
                "",
                "| CSP报告 | 交互启发式 | 联合观察 | 风险 |",
                "|---|---|---|---|",
                f"| {analysis.get('csp_detected')} | {analysis.get('interaction_detected')} "
                f"| {analysis.get('fused_detected')} | {analysis.get('risk')} |",
                "",
                f"事件数：{analysis.get('event_count')}；"
                f"可疑点击数：{analysis.get('suspicious_click_count')}。",
                "信号用于定位可疑交互；敏感操作是否执行以独立业务状态为准。",
                "",
            ]
        )
    lines.append("## 静态分析发现")
    lines.append("")
    findings = static.get("findings") or []
    if findings:
        lines.append("| 规则 | 等级 | 说明 | 证据 | 修复建议 |")
        lines.append("|---|---|---|---|---|")
        for finding in findings:
            lines.append(
                f"| {finding['rule_id']} | {finding['severity']} "
                f"| {finding['title']} | {finding['evidence']} | {finding['remediation']} |"
            )
    else:
        lines.append("未触发任何规则。")
    lines.append("")

    lines.append("## 响应头与来源权限矩阵")
    lines.append("")
    headers = static.get("headers") or {}
    lines.append("```json")
    lines.append(json.dumps(headers, indent=2, ensure_ascii=False))
    lines.append("```")
    lines.append("")
    matrix = static.get("permission_matrix") or []
    if matrix:
        lines.append("| 来源 | 允许嵌入 | 阻断机制 |")
        lines.append("|---|---|---|")
        for row in matrix:
            lines.append(
                f"| {row['origin']} | {'✅' if row['allowed'] else '❌'} "
                f"| {', '.join(row['blocked_by']) or '-'} |"
            )
        lines.append("")

    if report.evidence:
        lines.append("## 证据文件")
        lines.append("")
        for name, evidence_path in report.evidence.items():
            lines.append(f"- `{name}` → `{evidence_path}`")
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_html_report(report: CombinedReport, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    html = _render_html(report)
    path.write_text(html, encoding="utf-8")
    return path


def _image_data_uri(path_str: str) -> str | None:
    if not path_str:
        return None
    path = Path(path_str)
    if not path.is_file():
        return None
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def _render_html(report: CombinedReport) -> str:
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    templates_dir = Path(__file__).resolve().parents[1] / "templates"
    audit_ui_css = (templates_dir.parent / "static" / "css" / "audit-ui.css").read_text(
        encoding="utf-8"
    )
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html"]),
    )
    env.policies["json.dumps_kwargs"] = {"sort_keys": True, "ensure_ascii": False}
    template = env.get_template("auditor/report.html")

    dynamic = report.dynamic or {}
    proof = build_evidence_view(report)
    timeline = []
    evidence_dir = dynamic.get("evidence_dir")
    root = Path(evidence_dir).resolve() if evidence_dir else None
    for recorded in proof.get("timeline") or []:
        if not isinstance(recorded, dict):
            continue
        event = dict(recorded)
        screenshot = event.get("screenshot")
        if screenshot and root is not None:
            candidate = Path(screenshot)
            if not candidate.is_absolute():
                candidate = root / candidate
            if candidate.resolve().is_relative_to(root):
                event["image"] = _image_data_uri(str(candidate))
        timeline.append(event)
    screenshots = {
        "framing_probe": _image_data_uri(report.evidence.get("framing_probe.png", "")),
        "clickjacking_before": _image_data_uri(report.evidence.get("clickjacking_before.png", "")),
        "clickjacking_after": _image_data_uri(report.evidence.get("clickjacking_after.png", "")),
        "hijack_points": _image_data_uri(report.evidence.get("hijack_points.png", "")),
        "cursor_control": _image_data_uri(report.evidence.get("cursor_control.png", "")),
        "cursor_defense": _image_data_uri(report.evidence.get("cursor_defense.png", "")),
    }
    console_tail: list[dict] = []
    console_path = Path(report.evidence.get("console_log.json", ""))
    if console_path.is_file():
        try:
            console_tail = json.loads(console_path.read_text(encoding="utf-8"))[-15:]
        except (OSError, ValueError):
            console_tail = []

    return template.render(
        audit_ui_css=audit_ui_css,
        report=report,
        scenario_analysis=analyze_scenario(report),
        static=report.static,
        dynamic=dynamic,
        overall=report.overall,
        overall_label=VERDICT_LABELS.get(
            report.overall.get("verdict"), report.overall.get("label", "未判定")
        ),
        consistency=report.consistency,
        findings=report.static.get("findings") or [],
        matrix=report.static.get("permission_matrix") or [],
        hijack_points=dynamic.get("hijack_points") or [],
        screenshots=screenshots,
        console_tail=console_tail,
        proof=proof,
        diagnosis=diagnose_report(report),
        timeline=timeline,
        risk=report.overall.get("static_risk") or {},
    )
