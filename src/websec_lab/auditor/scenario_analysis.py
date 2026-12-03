"""Scenario-specific explanations derived from saved browser observations."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from websec_lab.auditor.dynamic.collectors import public_details
from websec_lab.auditor.scenarios import SCENARIOS


def _dict(value: Any) -> dict:
    return dict(value) if isinstance(value, Mapping) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _payload(report: Any) -> dict:
    if isinstance(report, Mapping):
        return dict(report)
    return {
        key: getattr(report, key, None)
        for key in ("dynamic", "run_conditions", "overall", "target_url")
    }


def scenario_evidence(report: Any) -> dict:
    data = _payload(report)
    dynamic = _dict(data.get("dynamic"))
    click = _dict(dynamic.get("clickjacking"))
    return _dict(dynamic.get("scenario_evidence")) or _dict(click.get("scenario_evidence"))


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _point(value: Any) -> tuple[float, float] | None:
    item = _dict(value)
    x = _number(item.get("x", item.get("clientX")))
    y = _number(item.get("y", item.get("clientY")))
    return (x, y) if x is not None and y is not None else None


def _inside(point: Any, rect: Any) -> bool | None:
    coordinates = _point(point)
    box = _dict(rect)
    x, y = _number(box.get("x", box.get("left"))), _number(box.get("y", box.get("top")))
    width, height = _number(box.get("width")), _number(box.get("height"))
    if coordinates is None or any(value is None for value in (x, y, width, height)):
        return None
    return x <= coordinates[0] <= x + width and y <= coordinates[1] <= y + height


def _selector(event: Any) -> str | None:
    observed = _dict(event)
    value = observed.get("selector") or _dict(observed.get("target")).get("selector")
    return value if isinstance(value, str) else None


def _trusted(event: Any) -> bool:
    observed = _dict(event)
    return observed.get("trusted") is True or observed.get("isTrusted") is True


def cursor_misdirection_verified(evidence: Any) -> bool:
    """Require native event and measured geometry; an outcome flag is insufficient."""
    evidence = _dict(evidence)
    measurements = _dict(evidence.get("measurements"))
    event = _dict(measurements.get("native_observed"))
    real = measurements.get("real_pointer")
    fake = measurements.get("fake_pointer")
    real_point, fake_point = _point(real), _point(fake)
    return bool(
        evidence.get("executed") is True
        and measurements.get("cursor_hidden") is True
        and real_point is not None
        and fake_point is not None
        and real_point != fake_point
        and _inside(real, measurements.get("target_rect")) is True
        and _inside(fake, measurements.get("decoy_rect")) is True
        and _trusted(event)
        and _selector(event) == "#cursor-target"
    )


def cursor_native_pointer_verified(evidence: Any) -> bool:
    """Verify the local pointer correction from CSS, geometry and native input."""
    evidence = _dict(evidence)
    for saved in _list(evidence.get("controls")):
        control = _dict(saved)
        if control.get("kind") != "native_pointer":
            continue
        event = _dict(control.get("native_observed"))
        styles = _dict(control.get("cursor_styles"))
        return bool(
            evidence.get("executed") is True
            and control.get("defense_enabled") is True
            and control.get("fake_cursor_visible") is False
            and all(styles.get(role) == "auto" for role in ("stage", "decoy", "target"))
            and _trusted(event)
            and _selector(event) == "#cursor-decoy"
            and _inside(event.get("coordinates"), control.get("decoy_rect")) is True
        )
    return False


def window_isolation_verified(evidence: Any) -> bool:
    evidence = _dict(evidence)
    measurements = _dict(evidence.get("measurements"))
    return bool(
        evidence.get("executed") is True
        and _trusted(measurements.get("first_native_event"))
        and measurements.get("decoy_closed") is True
        and measurements.get("target_handle_available") is False
        and measurements.get("second_click_performed") is False
    )


def _check(label: str, result: bool | None, detail: str, reference: str) -> dict:
    return {
        "label": label,
        "status": "observed" if result is True else "different" if result is False else "unknown",
        "status_label": (
            "已确认" if result is True else "不符合该条件" if result is False else "未记录"
        ),
        "detail": detail,
        "reference": reference,
    }


def _bool_text(value: Any) -> str:
    return "是" if value is True else "否" if value is False else "未记录"


def _text(value: Any) -> str:
    if value is None:
        return "未记录"
    if isinstance(value, bool):
        return _bool_text(value)
    if isinstance(value, (dict, list)):
        import json

        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _first(mapping: dict, *names: str) -> Any:
    return next((mapping[key] for key in names if mapping.get(key) is not None), None)


def _geometry(step: dict) -> dict:
    return _dict(step.get("mechanism")) or _dict(step.get("geometry"))


def _rect_summary(value: Any) -> str:
    rect = _dict(value)
    if not rect:
        return "未记录"
    return " · ".join(f"{name}={_text(rect.get(name))}" for name in ("x", "y", "width", "height"))


def analyze_scenario(report: Any) -> dict[str, Any]:
    data = _payload(report)
    dynamic = _dict(data.get("dynamic"))
    conditions = _dict(data.get("run_conditions"))
    click = _dict(dynamic.get("clickjacking"))
    evidence = scenario_evidence(data)
    key = conditions.get("scenario") or dynamic.get("scenario") or evidence.get("scenario")
    metadata = SCENARIOS.get(key, {})
    control_kind = conditions.get("kind")
    if not metadata and control_kind in {"legit", "normal"}:
        metadata = {
            "label": "合法合作方支付对照" if control_kind == "legit" else "直接正常支付对照",
            "mode": "business",
            "mechanism": (
                "由合作方页面嵌入银行组件，核对正常支付能否完成。"
                if control_kind == "legit"
                else "在银行顶层页面执行正常支付，核对业务可用性。"
            ),
        }
    measurements = _dict(evidence.get("measurements"))
    steps = [_dict(item) for item in _list(click.get("steps")) if isinstance(item, Mapping)]
    framing = _dict(dynamic.get("framing"))
    executed = (
        evidence.get("executed") is True
        or click.get("clicked") is True
        or any(step.get("clicked") is True for step in steps)
    )
    if key == "probe":
        executed = framing.get("verdict") in {"allowed", "blocked"}
    result = {
        "scenario": key or "unknown",
        "label": metadata.get("label", "未记录验证场景"),
        "sequence": metadata.get("sequence", ""),
        "mode": metadata.get("mode", "business"),
        "mechanism": metadata.get("mechanism", "旧记录没有保存场景标识。"),
        "executed": executed,
        "input_kind": evidence.get("input_kind") or None,
        "input_label": {
            "mouse": "鼠标",
            "touch": "触摸",
            "none": "不点击",
            "two-window-sequence": "双窗口鼠标序列",
        }.get(evidence.get("input_kind"), "未记录"),
        "source_url": evidence.get("source_url")
        or next((item.get("probe_url") for item in steps if item.get("probe_url")), None),
        "execution_label": (
            "合作方业务页面"
            if control_kind == "legit"
            else (
                "银行顶层页面"
                if control_kind == "normal"
                else (
                    "原演示页"
                    if key == "cursor"
                    else "受控双窗口流程" if key == "window" else "专用嵌入测试页"
                )
            )
        ),
        "checks": [],
        "metrics": [],
        "steps": [],
        "controls": [_dict(item) for item in _list(evidence.get("controls"))],
        "interaction_verified": False,
        "conclusion": "场景没有保存完成验证的记录。",
        "observations": evidence,
    }
    checks, metrics = result["checks"], result["metrics"]
    for index, step in enumerate(steps):
        geometry = _geometry(step)
        native = _dict(step.get("observed_target"))
        input_events = [
            _dict(event)
            for event in _list(step.get("native_input_events"))
            if isinstance(event, Mapping)
        ]
        native_touch = any(
            _trusted(event)
            and (
                event.get("pointer_type") == "touch"
                or event.get("event_type") in {"touchstart", "touchend"}
            )
            for event in input_events
        )
        result["steps"].append(
            {
                "index": step.get("index", index + 1),
                "target_url": step.get("target_url"),
                "coordinates": step.get("coordinates"),
                "clicked": step.get("clicked"),
                "hit_match": step.get("hit_match"),
                "selector": _selector(native),
                "trusted": native.get("trusted", native.get("isTrusted")),
                "input_kind": step.get("input_kind")
                or geometry.get("input_kind")
                or evidence.get("input_kind"),
                "pointer_type": (
                    (native.get("pointer_type") or native.get("pointerType"))
                    if _trusted(native)
                    else None
                )
                or ("touch" if native_touch else None),
                "native_input_events": input_events,
                "mechanism": geometry,
                "after_observation": step.get("after_observation"),
            }
        )
    if key == "probe":
        verdict = framing.get("verdict")
        metrics.extend(
            [
                {
                    "label": "浏览器嵌入",
                    "value": {"allowed": "允许", "blocked": "阻断"}.get(verdict, "未确认"),
                },
                {
                    "label": "阻断机制",
                    "value": " / ".join(str(item) for item in _list(framing.get("blocked_by")))
                    or "未记录",
                },
            ]
        )
        checks.append(
            _check(
                "已完成嵌入观察",
                verdict in {"allowed", "blocked"} or None,
                "探针只检测加载与策略，不执行转账或授权。",
                "dynamic.framing",
            )
        )
        result["conclusion"] = (
            "已记录目标允许被本次来源嵌入。"
            if verdict == "allowed"
            else (
                "已记录浏览器阻断本次来源的嵌入。"
                if verdict == "blocked"
                else "尚未确认浏览器嵌入结果。"
            )
        )
    elif key == "cursor":
        event = _dict(measurements.get("native_observed"))
        verified = cursor_misdirection_verified(evidence)
        result["interaction_verified"] = verified
        native_control = next(
            (
                _dict(item)
                for item in _list(evidence.get("controls"))
                if _dict(item).get("kind") == "native_pointer"
            ),
            None,
        )
        corrected = cursor_native_pointer_verified(evidence)
        conditions = _dict(data.get("run_conditions"))
        result["cursor_defense"] = {
            "profile_before": conditions.get("defense_before"),
            "profile_after": conditions.get("defense_after"),
            "header_applicable": False,
            "explanation": (
                "XFO / CSP frame-ancestors 控制页面嵌入；"
                "本场景在同页用 CSS 制造光标错位，嵌入策略不适用。"
            ),
            "correction_name": "恢复真实光标（本页交互修正对照）",
            "correction_recorded": native_control is not None,
            "correction_verified": corrected if native_control is not None else None,
            "scope": (
                "修正对照恢复本页系统光标并隐藏假光标，验证实际命中；"
                "不代表浏览器能替用户修正任意恶意网站。"
            ),
            "actual_selector": _selector(_dict(native_control).get("native_observed")),
        }
        for control in result["controls"]:
            if control.get("kind") == "native_pointer":
                control["passed"] = corrected
        checks.extend(
            [
                _check(
                    "隐藏系统光标",
                    measurements.get("cursor_hidden"),
                    "读取演示区域的实际 cursor 样式。",
                    "dynamic.scenario_evidence.measurements.cursor_hidden",
                ),
                _check(
                    "假光标显示在诱饵上",
                    _inside(measurements.get("fake_pointer"), measurements.get("decoy_rect")),
                    "用实际显示坐标与诱饵矩形核对。",
                    "dynamic.scenario_evidence.measurements.fake_pointer",
                ),
                _check(
                    "原生点击落到另一个控件",
                    _trusted(event) and _selector(event) == "#cursor-target" if event else None,
                    "核对可信浏览器事件的真实目标。",
                    "dynamic.scenario_evidence.measurements.native_observed",
                ),
            ]
        )
        metrics.extend(
            {"label": label, "value": _text(measurements.get(name))}
            for name, label in (
                ("offset", "光标位移"),
                ("real_pointer", "真实指针坐标"),
                ("fake_pointer", "假光标坐标"),
            )
        )
        metrics.append({"label": "实际命中元素", "value": _selector(event) or "未记录"})
        if measurements.get("positioning_mode") == "adaptive":
            metrics.extend(
                [
                    {"label": "定位方式", "value": "按布局动态计算位移"},
                    {"label": "布局版本", "value": _text(measurements.get("layout_revision"))},
                    {"label": "运行视口与缩放信息", "value": _text(measurements.get("viewport"))},
                ]
            )
        result["conclusion"] = (
            "已核验假光标指向诱饵、原生点击命中另一控件的错位现象。该演示验证界面交互，不产生银行转账。"
            if verified
            else "已记录光标对照结果，尚未核验完整的错位点击链。"
        )
    else:
        first = steps[0] if steps else {}
        geometry = _geometry(first)
        rects = _dict(geometry.get("rects"))
        point = first.get("coordinates")
        decoy_rect = _first(geometry, "decoy_rect", "decoy") or rects.get("decoy")
        iframe_rect = _first(geometry, "frame_rect", "iframe_rect", "iframe") or rects.get("iframe")
        if key in {"overlay", "clip", "bust", "scroll", "tap"}:
            metrics.extend(
                [
                    {"label": "实际输入坐标（视口 CSS px）", "value": _text(point)},
                    {"label": "iframe 透明度", "value": _text(_dict(iframe_rect).get("opacity"))},
                    {"label": "iframe 边界（视口 CSS px）", "value": _rect_summary(iframe_rect)},
                    {"label": "诱饵边界（视口 CSS px）", "value": _rect_summary(decoy_rect)},
                ]
            )
            checks.append(
                _check(
                    "诱导位置位于目标 iframe 内",
                    _inside(point, iframe_rect),
                    "将实际输入坐标与 iframe 的浏览器矩形核对。",
                    "dynamic.clickjacking.steps[0].mechanism",
                )
            )
            checks.append(
                _check(
                    "实际输入位于诱饵范围",
                    _inside(point, decoy_rect),
                    "核对诱导控件与实际输入坐标的重合关系。",
                    "dynamic.clickjacking.steps[0].coordinates",
                )
            )
        if key == "clip":
            clip_rect = _first(geometry, "clip_rect", "clip") or rects.get("clip")
            checks.append(
                _check(
                    "输入位于裁剪窗口内",
                    _inside(point, clip_rect),
                    "用裁剪窗口的真实边界核对落点。",
                    "dynamic.clickjacking.steps[0].mechanism",
                )
            )
            metrics.append({"label": "裁剪窗口", "value": _rect_summary(clip_rect)})
        if key == "multistep":
            paths = [urlsplit(str(step.get("target_url") or "")).path for step in steps]
            ordered = (
                paths[:2] == ["/lab/quick-grant", "/lab/quick-transfer"]
                if len(paths) >= 2
                else None
            )
            checks.append(
                _check(
                    "先授权，再转账",
                    ordered,
                    "分别保留两个目标的输入、实际命中和操作后观察。",
                    "dynamic.clickjacking.steps",
                )
            )
            metrics.append({"label": "已记录步骤", "value": str(len(steps))})
        if key == "bust":
            sandbox = _first(geometry, "sandbox", "sandbox_attr")
            if sandbox is None:
                sandbox = _dict(iframe_rect).get("sandbox")
            if sandbox is None:
                sandbox = _first(measurements, "sandbox", "sandbox_attr")
            flags = (
                sandbox.split()
                if isinstance(sandbox, str)
                else sandbox if isinstance(sandbox, list) else None
            )
            restricted = "allow-scripts" not in flags if flags is not None else None
            checks.append(
                _check(
                    "沙箱没有允许目标脚本",
                    restricted,
                    "读取 iframe 的 sandbox 属性，和普通嵌入对照。",
                    "dynamic.scenario_evidence.controls",
                )
            )
            metrics.append({"label": "实际 sandbox", "value": _text(sandbox)})
            normal = next(
                (
                    _dict(control.get("framing"))
                    for control in result["controls"]
                    if isinstance(control, dict) and control.get("framing")
                ),
                {},
            )
            if normal:
                metrics.append(
                    {
                        "label": "普通嵌入对照",
                        "value": {"allowed": "已加载", "blocked": "被响应头阻断"}.get(
                            normal.get("verdict"), "未确认"
                        ),
                    }
                )
                metrics.append(
                    {
                        "label": "普通嵌入发生跳出",
                        "value": _bool_text(_dict(normal.get("signals")).get("busted_out")),
                    }
                )
        if key == "scroll":
            before = _first(measurements, "scroll_before", "before_scroll_y", "scroll_y_before")
            after = _first(measurements, "scroll_after", "after_scroll_y", "scroll_y_after")
            scroll_control = _dict(geometry.get("scroll_control"))
            if before is None:
                before = _dict(scroll_control.get("before")).get("scroll_y")
            if after is None:
                after = _dict(scroll_control.get("after")).get("scroll_y")
            changed = (
                after > before
                if _number(before) is not None and _number(after) is not None
                else None
            )
            checks.append(
                _check(
                    "滚动后再定位",
                    changed,
                    "核对实际滚轮输入、滚动位置和激活后的覆盖关系。",
                    "dynamic.scenario_evidence.measurements",
                )
            )
            metrics.extend(
                [
                    {"label": "滚动前位置", "value": _text(before)},
                    {"label": "滚动后位置", "value": _text(after)},
                ]
            )
            metrics.append(
                {"label": "实际滚轮输入", "value": _text(scroll_control.get("wheel_delta_y"))}
            )
        if key == "tap":
            pointer_types = [
                step["pointer_type"] for step in result["steps"] if step.get("pointer_type")
            ]
            checks.append(
                _check(
                    "原生触摸输入",
                    "touch" in pointer_types if pointer_types else None,
                    "移动视口与触摸事件分别核验。",
                    "dynamic.clickjacking.steps[].observed_target.pointer_type",
                )
            )
            metrics.append(
                {"label": "实际 Pointer 类型", "value": " / ".join(pointer_types) or "未记录"}
            )
        if key == "window":
            closed = _first(measurements, "popup_closed", "decoy_closed", "first_window_closed")
            first_event = _dict(measurements.get("first_native_event"))
            second_event = _dict(measurements.get("second_native_event"))
            first_point = _point(first_event.get("coordinates"))
            second_point = _point(second_event.get("coordinates"))
            same_input_coordinates = (
                first_point == second_point
                if measurements.get("second_click_performed") is True
                and _trusted(first_event)
                and _trusted(second_event)
                and first_point is not None
                and second_point is not None
                else None
            )
            checks.append(
                _check(
                    "诱导窗口关闭已记录",
                    closed,
                    "记录诱导窗口关闭与目标窗口接收后续输入的顺序。",
                    "dynamic.scenario_evidence.measurements",
                )
            )
            metrics.append({"label": "窗口关闭", "value": _bool_text(closed)})
            checks.append(
                _check(
                    "两次输入使用同一视口坐标",
                    same_input_coordinates,
                    "根据第一步与第二步的实际输入位置核对。",
                    "dynamic.scenario_evidence.measurements.first_native_event.coordinates"
                    " / second_native_event.coordinates",
                )
            )
            metrics.append({"label": "执行范围", "value": "受控浏览器双窗口顺序"})
            if window_isolation_verified(evidence):
                checks.append(
                    _check(
                        "目标窗口联系不可用",
                        True,
                        "诱导窗口已关闭，原生首击已保存，后续操作因目标窗口联系不可用而停止。",
                        "dynamic.scenario_evidence.measurements",
                    )
                )
        if steps:
            matched = [step.get("hit_match") for step in steps]
            checks.append(
                _check(
                    "逐步核对实际命中",
                    (
                        all(item is True for item in matched)
                        if all(item is not None for item in matched)
                        else None
                    ),
                    "浏览器观察到的真实目标与预期元素分开保存。",
                    "dynamic.clickjacking.steps[].observed_target",
                )
            )
        triggered = click.get("sensitive_action_triggered")
        result["conclusion"] = (
            "操作已产生本次关联业务记录，详见业务结果与逐步回放。"
            if triggered is True
            else (
                "场景已执行，未观察到关联业务变化；可查看输入、会话和操作后画面定位原因。"
                if triggered is False and executed
                else "尚未核验本场景的业务影响。"
            )
        )
        if key == "window" and window_isolation_verified(evidence) and triggered is not True:
            result["conclusion"] = (
                "已记录诱导窗口关闭后目标窗口联系不可用，流程未执行第二次目标点击。"
            )
    result["observations"] = {"scenario_evidence": evidence, "steps": result["steps"]}
    return public_details(result)
