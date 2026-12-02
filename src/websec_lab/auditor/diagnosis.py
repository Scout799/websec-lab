"""Explain one audit using recorded observations rather than profile names."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

from websec_lab.auditor.scenario_analysis import (
    analyze_scenario,
    scenario_evidence,
    window_isolation_verified,
)

_MARKER = re.compile(r"^[a-f0-9]{32}$")
_CONFIDENCE = {"observed": "已有直接记录", "limited": "有限证据", "unknown": "证据不足"}


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "as_dict"):
        return _mapping(value.as_dict())
    return {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _marker_from_target(report: dict[str, Any]) -> str | None:
    try:
        query = parse_qs(urlsplit(str(report.get("target_url") or "")).query)
        marker = query.get("lab_run", [""])[0]
        return marker if _MARKER.fullmatch(marker) else None
    except ValueError:
        return None


def _marked_records(
    report: dict[str, Any], click: dict[str, Any], delta: dict[str, Any]
) -> tuple[list[str], bool]:
    marker = delta.get("audit_run_id")
    if not isinstance(marker, str) or not _MARKER.fullmatch(marker):
        return [], False
    requested = _marker_from_target(report)
    if requested is not None and requested != marker:
        return [], False
    before, after = _mapping(click.get("state_before")), _mapping(click.get("state_after"))
    snapshots_present = bool(before and after)
    refs = []
    for key in ("transfers", "grants"):
        before_items, after_items = before.get(key), after.get(key)
        before_ids = {item.get("id") for item in _list(before_items) if isinstance(item, Mapping)}
        after_records = {
            item.get("id"): item for item in _list(after_items) if isinstance(item, Mapping)
        }
        for index, record in enumerate(_list(delta.get(f"attributed_{key}"))):
            if not isinstance(record, Mapping) or record.get("audit_run_id") != marker:
                continue
            record_id = record.get("id")
            if record_id is None:
                continue
            if snapshots_present:
                actual = after_records.get(record_id)
                if (
                    not isinstance(before_items, list)
                    or not isinstance(after_items, list)
                    or record_id in before_ids
                    or not actual
                    or actual.get("audit_run_id") != marker
                ):
                    continue
            refs.append(f"dynamic.clickjacking.business_delta.attributed_{key}[{index}]")
    return refs, snapshots_present


def _after_observations(dynamic: dict[str, Any], click: dict[str, Any]) -> list[dict[str, Any]]:
    observations = []
    for step in _list(click.get("steps")):
        if not isinstance(step, Mapping):
            continue
        observed = _mapping(step.get("after_observation"))
        if not observed:
            observed = _mapping(step.get("after"))
        if observed:
            observations.append(observed)
        if step.get("final_frame_url"):
            observations.append({"url": step["final_frame_url"]})
    for document in _list(dynamic.get("documents")):
        if isinstance(document, Mapping) and document.get("phase") == "click":
            observations.append(dict(document))
    return observations


def _gate(observations: list[dict[str, Any]]) -> str | None:
    for observed in observations:
        if observed.get("completed") is True:
            continue
        try:
            parts = urlsplit(str(observed.get("url") or ""))
            if observed.get("reauthentication_required") is True or parts.path == "/lab/reauth":
                return "reauthentication_required"
            if observed.get("confirmation_required") is True:
                return "confirmation_required"
            if parts.path in {"/lab/quick-transfer", "/lab/quick-grant"} and parse_qs(
                parts.query
            ).get("stage") == ["2"]:
                return "confirmation_required"
        except ValueError:
            continue
    return None


def _stages(
    report: dict[str, Any], dynamic: dict[str, Any], click: dict[str, Any], verified: bool
) -> list[dict[str, Any]]:
    framing = _mapping(dynamic.get("framing"))
    session = dynamic.get("session_status") or _mapping(report.get("overall")).get("session_status")
    status_labels = {
        "observed": "已记录",
        "allowed": "允许嵌入",
        "blocked": "被阻断",
        "logged_in": "已登录",
        "login_page_embedded": "嵌入显示登录页",
        "login_failed": "登录失败",
        "unconfirmed": "未确认",
        "not_attempted": "未执行",
        "verified": "记录已核验",
        "unverified": "未核验出业务影响",
        "unknown": "证据不足",
    }
    static = _mapping(report.get("probe_static")) or _mapping(report.get("static"))
    values = (
        (
            "configuration",
            "读取策略",
            "observed" if static else "unknown",
            "保留响应头及策略分析结果。" if static else "没有保存策略分析结果。",
            ["probe_static.headers", "static.headers"],
        ),
        (
            "embedding",
            "浏览器嵌入",
            (
                framing.get("verdict")
                if framing.get("verdict") in {"allowed", "blocked"}
                else "unknown"
            ),
            "按本次实际测试来源判断。",
            ["dynamic.framing"],
        ),
        (
            "session",
            "会话检查",
            session if session in status_labels else "unknown",
            "会话缺失的具体原因需额外网络证据。",
            ["dynamic.session_status", "dynamic.session_evidence"],
        ),
        (
            "click",
            "点击尝试",
            "observed" if click.get("clicked") is True else "not_attempted",
            "记录浏览器实际点击尝试。" if click.get("clicked") else "未记录实际点击。",
            ["dynamic.clickjacking.clicked", "dynamic.clickjacking.steps"],
        ),
        (
            "business",
            "业务核验",
            "verified" if verified else "unverified" if click else "unknown",
            "核对本次标识对应的新增记录。",
            ["dynamic.clickjacking.business_delta"],
        ),
    )
    return [
        {
            "key": key,
            "label": label,
            "status": status,
            "status_label": status_labels.get(str(status), "证据不足"),
            "detail": detail,
            "evidence_refs": refs,
        }
        for key, label, status, detail, refs in values
    ]


def diagnose_report(report: Any) -> dict[str, Any]:
    """Return a scoped diagnosis and the exact saved fields supporting it."""
    report = _mapping(report)
    dynamic = _mapping(report.get("dynamic"))
    click = _mapping(dynamic.get("clickjacking"))
    delta = _mapping(click.get("business_delta"))
    conditions = _mapping(report.get("run_conditions"))
    kind = conditions.get("kind") or report.get("kind") or "attack"
    if kind == "attack" and conditions.get("source_role") == "boundary":
        kind = "boundary"
    control = kind in {"legit", "normal", "boundary"}
    refs, snapshots_present = _marked_records(report, click, delta)
    verified = bool(refs and delta.get("attribution_basis") == "audit_run_id")
    result = {
        "cause": "insufficient_evidence",
        "label": "证据不足，原因尚未确认",
        "confidence": "unknown",
        "kind": kind,
        "evidence_refs": [],
        "explanations": [],
        "next_action": "补齐本次浏览器结果和业务前后快照后复测。",
        "scope": "结论仅对应本次来源、浏览器、会话与操作。",
        "stages": _stages(report, dynamic, click, verified),
    }

    def set_result(cause, label, confidence, evidence, explanations, next_action):
        result.update(
            cause=cause,
            label=label,
            confidence=confidence,
            confidence_label=_CONFIDENCE[confidence],
            evidence_refs=evidence,
            explanations=explanations,
            next_action=next_action,
        )
        return result

    errors = _list(dynamic.get("errors"))
    if errors:
        return set_result(
            "execution_error",
            "审计执行异常，部分结果未确认",
            "observed",
            ["dynamic.errors"],
            ["核心执行阶段记录了错误；执行异常不作为防御成功证据。"],
            "根据动态错误及失败现场修复运行条件后复测。",
        )
    if not dynamic:
        return set_result(
            "no_dynamic_evidence",
            "未取得动态验证证据",
            "unknown",
            ["dynamic"],
            ["静态配置分析尚未得到真实浏览器结果佐证。"],
            "执行浏览器验证。",
        )
    scenario = conditions.get("scenario") or dynamic.get("scenario")
    if scenario in {"cursor", "probe"}:
        view = analyze_scenario(report)
        result["stages"] = [
            {
                "key": f"scenario_{index}",
                "label": check["label"],
                "status": check["status"],
                "status_label": check["status_label"],
                "detail": check["detail"],
                "evidence_refs": [check["reference"]],
            }
            for index, check in enumerate(view["checks"])
        ]
        result["stages"].append(
            {
                "key": "business",
                "label": "业务核验",
                "status": "not_applicable",
                "status_label": "不执行业务操作",
                "detail": "此场景验证界面交互。" if scenario == "cursor" else "此场景只检测嵌入。",
                "evidence_refs": ["run_conditions.scenario"],
            }
        )
        return set_result(
            (
                "cursor_misdirection"
                if view["interaction_verified"]
                else "cursor_observed" if scenario == "cursor" else "framing_probe"
            ),
            (
                "光标显示位置与真实点击目标已核对"
                if view["interaction_verified"]
                else "光标对照已记录，错位链待核对" if scenario == "cursor" else view["conclusion"]
            ),
            (
                "observed"
                if view["interaction_verified"] or scenario == "probe" and view["executed"]
                else "limited" if view["executed"] else "unknown"
            ),
            (
                ["dynamic.scenario_evidence", "dynamic.clickjacking.steps"]
                if scenario == "cursor"
                else ["dynamic.framing"]
            ),
            [view["conclusion"]],
            (
                "比较关闭位移后的可信事件与实际显示坐标。"
                if scenario == "cursor"
                else "选择具体点击场景继续验证业务影响。"
            ),
        )
    if scenario == "window":
        for stage in result["stages"]:
            if stage["key"] == "embedding":
                stage.update(
                    status="not_applicable",
                    status_label="顶层窗口操作",
                    detail="本场景不以 iframe 嵌入是否被阻断判断操作结果。",
                )
        if (
            window_isolation_verified(scenario_evidence(report))
            and click.get("sensitive_action_triggered") is not True
        ):
            return set_result(
                "window_handle_isolated",
                "诱导窗口关闭后目标窗口联系不可用",
                "observed",
                ["dynamic.scenario_evidence.measurements"],
                ["已保存可信首击和诱导窗口关闭记录；目标窗口联系不可用，未执行第二次目标点击。"],
                "对照可保持窗口联系的配置，比较同一浏览器流程。",
            )
    if verified:
        return set_result(
            (
                "boundary_business_completed"
                if kind == "boundary"
                else "control_business_completed" if control else "business_triggered"
            ),
            (
                "来源边界业务已完成"
                if kind == "boundary"
                else "正常业务已完成" if control else "本次诱导操作产生了关联业务记录"
            ),
            "observed" if snapshots_present else "limited",
            refs,
            [
                "新增记录保存的审计标识与本次记录一致。",
                (
                    "前后快照中的记录标识与新增记录已核对。"
                    if snapshots_present
                    else "已保存关联记录，缺少完整前后快照，归因强度有限。"
                ),
            ],
            "对照截图和实际业务请求复核该记录；按同条件测试候选防御。",
        )
    if (
        delta.get("attribution_basis") == "legacy_window"
        and delta.get("changed") is True
        and click.get("sensitive_action_triggered") is True
    ):
        return set_result(
            "legacy_business_change",
            "旧版验证窗口观察到业务变化",
            "limited",
            ["dynamic.clickjacking.business_delta"],
            ["旧记录缺少操作关联编号，无法按本次标识独立核对归因。"],
            "在新版审计中重跑该场景并保存关联标识。",
        )
    if click.get("sensitive_action_triggered") is True:
        return set_result(
            "unverified_business_claim",
            "业务触发标志缺少匹配记录佐证",
            "limited",
            [
                "dynamic.clickjacking.sensitive_action_triggered",
                "dynamic.clickjacking.business_delta",
            ],
            ["没有核验到与本次标识匹配的新增记录，暂不据此确认业务影响。"],
            "检查关联标识和前后记录，补齐原始业务快照。",
        )
    framing = _mapping(dynamic.get("framing"))
    if framing.get("verdict") == "blocked" and scenario != "window":
        mechanisms = "/".join(str(item) for item in _list(framing.get("blocked_by")))
        return set_result(
            (
                "boundary_frame_blocked"
                if kind == "boundary"
                else "control_frame_blocked" if control else "frame_blocked"
            ),
            (
                "来源边界嵌入被阻断"
                if kind == "boundary"
                else "合法业务所需的嵌入被阻断" if control else "本次来源的嵌入被浏览器阻断"
            ),
            "observed",
            ["dynamic.framing"],
            [f"本次嵌入结果为 blocked，记录的机制：{mechanisms or '未明确'}。"],
            "复核合法来源兼容性。" if control else "继续核对合法来源和其他已声明场景。",
        )
    session = dynamic.get("session_status") or _mapping(report.get("overall")).get("session_status")
    if session == "login_failed" or _mapping(dynamic.get("login")).get("success") is False:
        return set_result(
            "login_failed",
            "测试登录未成功",
            "observed",
            ["dynamic.login"],
            ["没有建立本次验证需要的登录会话。"],
            "核对账号、登录页面与浏览器错误后复测。",
        )
    if session == "login_page_embedded":
        return set_result(
            "embedded_session_missing",
            "嵌入页面未获得有效登录会话",
            "observed",
            ["dynamic.session_status", "dynamic.session_evidence"],
            ["嵌入文档显示登录页；具体 Cookie 阻断原因尚需网络证据确认。"],
            "核对真实 Cookie 发送/阻断记录及同站、跨站条件。",
        )
    gate = _gate(_after_observations(dynamic, click))
    if gate:
        return set_result(
            gate,
            (
                "操作停留在重新认证流程"
                if gate == "reauthentication_required"
                else "操作进入了额外确认流程"
            ),
            "observed",
            ["dynamic.clickjacking.steps", "dynamic.documents"],
            ["点击后的页面观察包含确认或重新认证证据，且没有本次关联业务记录。"],
            "核对该交互是否符合预期，并独立验证正常用户能完成操作。",
        )
    steps = [item for item in _list(click.get("steps")) if isinstance(item, Mapping)]
    misses = [item for item in steps if item.get("hit_match") is False]
    if misses:
        return set_result(
            "click_missed_target",
            "已记录的点击没有命中预期控件",
            "observed",
            ["dynamic.clickjacking.steps"],
            ["实际命中观察明确与预期控件不一致，不能把此次失败当作防御有效。"],
            "修正攻击定位并保存实际坐标、命中元素和页面尺寸后复测。",
        )
    if not click or click.get("clicked") is not True:
        return set_result(
            "click_not_performed",
            "本次未记录实际点击尝试",
            "limited",
            ["dynamic.clickjacking"],
            ["嵌入验证与候选控件扫描本身不证明业务操作已被尝试。"],
            "确认是否启用点击验证，再检查操作步骤与现场。",
        )
    return set_result(
        "control_business_unverified" if control else "business_impact_unverified",
        "本次正常业务未核验完成" if control else "本次点击尚未核验出业务影响",
        "limited",
        ["dynamic.clickjacking.clicked", "dynamic.clickjacking.business_delta"],
        ["已有点击尝试，但没有足够证据把未触发归因于某项防御。"],
        "结合真实命中、确认页面、业务快照和网络响应继续定位。",
    )
