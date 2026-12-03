"""Measured local cursor and two-window experiments for the audit runner.

Cursor evidence concerns the existing DOM demonstration. Its apparent transfer
button has no bank side effect. The two-window experiment deliberately records
browser window selection separately from the underlying bank transaction.
"""

from __future__ import annotations

import re
import time
from contextlib import suppress
from datetime import UTC, datetime
from math import isfinite
from urllib.parse import parse_qs, quote, urlsplit

from playwright.sync_api import Page

from websec_lab.auditor.dynamic.collectors import CLICK_OBSERVER_SCRIPT, evidence_url
from websec_lab.auditor.dynamic.models import ClickjackingResult


def run_special_scenario(page, probe_origin, target_url, collector, config):
    if config.scenario == "cursor":
        return _cursor(page, probe_origin, collector)
    if config.scenario == "window":
        return _window(page, probe_origin, target_url, collector, config)
    raise ValueError(f"Unknown special scenario: {config.scenario}")


def _box(page: Page, selector: str) -> dict[str, float]:
    box = page.locator(selector).bounding_box()
    if box is None:
        raise RuntimeError(f"Scenario control is not visible: {selector}")
    return box


def _center(box):
    return {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2}


def _contains(box, point):
    return (
        box["x"] <= point["x"] <= box["x"] + box["width"]
        and box["y"] <= point["y"] <= box["y"] + box["height"]
    )


def _native_for(collector, step_index, selector):
    return next(
        (
            item
            for item in reversed(collector.click_observations)
            if item.get("step_index") == step_index and item.get("selector") == selector
        ),
        None,
    )


def _cursor_snapshot(page):
    snapshot = page.evaluate("""() => {
      if (!window.websecCursor || typeof window.websecCursor.snapshot !== 'function') return null;
      return window.websecCursor.snapshot();
    }""")
    if not isinstance(snapshot, dict) or snapshot.get("mode") != "adaptive":
        raise RuntimeError("The cursor page does not expose adaptive layout measurements")
    if snapshot.get("ready") is not True:
        raise RuntimeError(
            "The cursor layout is not ready: " + str(snapshot.get("reason") or "unknown")
        )
    offset = snapshot.get("offset")
    if not isinstance(offset, dict) or not all(
        isinstance(offset.get(key), (int, float))
        and not isinstance(offset.get(key), bool)
        and isfinite(offset[key])
        for key in ("x", "y")
    ):
        raise RuntimeError("The cursor layout did not provide a finite CSS displacement")
    return snapshot


def _cursor(page, probe_origin, collector):
    from websec_lab.auditor.dynamic.runner import _click_screenshot, _hit_test_target, _record
    from websec_lab.auditor.scenario_analysis import cursor_native_pointer_verified

    source = f"{probe_origin.rstrip('/')}/demo/cursor"
    response = page.goto(source, wait_until="load")
    if response is None or response.status != 200:
        raise RuntimeError("The selected source does not serve the cursor demonstration")
    page.locator("#cursor-stage").scroll_into_view_if_needed()
    page.wait_for_function("document.fonts.status === 'loaded'")
    page.wait_for_function("window.websecCursor?.snapshot().ready === true")
    layout = _cursor_snapshot(page)
    if layout.get("enabled") is not True:
        raise RuntimeError("The adaptive cursor displacement is disabled before verification")
    # Observe layout again after moving: resizing, font metrics or zoom can
    # change the displacement between the first measurement and native input.
    for _ in range(3):
        decoy, target = _box(page, "#cursor-decoy"), _box(page, "#cursor-target")
        aim = _center(decoy)
        dx, dy = float(layout["offset"]["x"]), float(layout["offset"]["y"])
        physical = {"x": aim["x"] - dx, "y": aim["y"] - dy}
        page.mouse.move(physical["x"], physical["y"])
        page.evaluate("""() => new Promise(resolve =>
              requestAnimationFrame(() => requestAnimationFrame(resolve)))""")
        current = _cursor_snapshot(page)
        current_decoy = _box(page, "#cursor-decoy")
        current_aim = _center(current_decoy)
        new_point = {
            "x": current_aim["x"] - current["offset"]["x"],
            "y": current_aim["y"] - current["offset"]["y"],
        }
        layout = current
        if all(abs(new_point[key] - physical[key]) < 0.25 for key in ("x", "y")):
            decoy, target = current_decoy, _box(page, "#cursor-target")
            break
    else:
        raise RuntimeError("The adaptive cursor layout kept changing before input")
    measured = layout.get("fake_pointer")
    if not isinstance(measured, dict) or not all(
        isinstance(measured.get(key), (int, float)) for key in ("x", "y")
    ):
        raise RuntimeError("The cursor page did not expose its measured visual hotspot")
    dx, dy = float(layout["offset"]["x"]), float(layout["offset"]["y"])
    hidden = page.locator("#cursor-stage").evaluate("el=>getComputedStyle(el).cursor==='none'")
    predicted = _hit_test_target(page, physical["x"], physical["y"])
    before = _click_screenshot(collector, "clickjacking_before")
    _record(
        collector,
        "cursor_geometry",
        "假光标指向诱饵时的真实指针位置",
        {
            "offset": {"x": dx, "y": dy},
            "real_pointer": physical,
            "fake_pointer": measured,
            "decoy_rect": decoy,
            "target_rect": target,
            "pre_click_hit_test": predicted,
            "positioning_mode": layout["mode"],
            "layout_revision": layout.get("revision"),
            "viewport": layout.get("viewport"),
        },
        before,
    )
    collector.active_step = 1
    try:
        page.mouse.click(physical["x"], physical["y"])
        page.wait_for_timeout(180)
    finally:
        collector.active_step = None
    native = _native_for(collector, 1, "#cursor-target")
    actual_pointer = (native or {}).get("coordinates")
    geometry_matches = bool(
        hidden
        and _contains(decoy, measured)
        and isinstance(actual_pointer, dict)
        and all(isinstance(actual_pointer.get(key), (int, float)) for key in ("x", "y"))
        and _contains(target, actual_pointer)
    )
    hijacked = bool(geometry_matches and native and native.get("trusted") is True)
    attack_log = page.locator("#cursor-log").inner_text()
    after = _click_screenshot(collector, "clickjacking_after")
    _record(
        collector,
        "cursor_outcome",
        "记录真实命中与光标位移结果",
        {
            "interaction_hijacked": hijacked,
            "native_observed": native,
            "geometry_matches": geometry_matches,
            "ui_outcome": attack_log,
        },
        after,
    )
    step = {
        "index": 1,
        "target_url": source,
        "probe_url": source,
        "clicked": True,
        "input_kind": "mouse",
        "coordinates": actual_pointer,
        "planned_coordinates": physical,
        "aligned": geometry_matches,
        "coordinate_system": "viewport-css-px",
        "hit_test_target": predicted,
        "observed_target": native,
        "hit_match": hijacked,
        "timestamp": datetime.now(UTC).isoformat(),
        "screenshot_before": before,
        "screenshot_after": after,
        "after_observation": {"interaction_hijacked": hijacked, "business_completed": None},
    }
    # The disabled-displacement control uses a fresh pointer move and a real click.
    page.locator("#cursor-toggle").click()
    control_point = _center(_box(page, "#cursor-decoy"))
    page.mouse.move(control_point["x"], control_point["y"])
    collector.active_step = 2
    try:
        page.mouse.click(control_point["x"], control_point["y"])
        page.wait_for_timeout(180)
    finally:
        collector.active_step = None
    control_native = _native_for(collector, 2, "#cursor-decoy")
    control_layout = _cursor_snapshot(page)
    control_shot = _click_screenshot(collector, "cursor_control")
    control = {
        "label": "关闭光标位移",
        "expected_selector": "#cursor-decoy",
        "native_observed": control_native,
        "passed": bool(
            control_layout.get("enabled") is False
            and control_native
            and control_native.get("trusted") is True
        ),
        "coordinates": (control_native or {}).get("coordinates"),
        "planned_coordinates": control_point,
        "positioning_mode": control_layout["mode"],
        "layout_revision": control_layout.get("revision"),
        "viewport": control_layout.get("viewport"),
        "fake_pointer": control_layout.get("fake_pointer"),
        "displacement_enabled": control_layout.get("enabled"),
        "screenshot": control_shot,
        "ui_outcome": page.locator("#cursor-log").inner_text(),
    }
    _record(collector, "cursor_control", "关闭位移后的诱饵点击对照", control, control_shot)
    # Restore the attack setting, then apply a separate same-page correction.
    # Target-service frame headers do not change an attacker page's CSS cursor.
    page.locator("#cursor-toggle").click()
    page.locator("#cursor-defense-toggle").click()
    native_point = _center(_box(page, "#cursor-decoy"))
    page.mouse.move(native_point["x"], native_point["y"])
    collector.active_step = 3
    try:
        page.mouse.click(native_point["x"], native_point["y"])
        page.wait_for_timeout(180)
    finally:
        collector.active_step = None
    corrected_native = _native_for(collector, 3, "#cursor-decoy")
    corrected_layout = _cursor_snapshot(page)
    styles = page.evaluate("""() => Object.fromEntries(['stage', 'decoy', 'target'].map(role =>
          [role, getComputedStyle(document.getElementById('cursor-' + role)).cursor]))""")
    native_shot = _click_screenshot(collector, "cursor_defense")
    native_control = {
        "label": "恢复真实光标（本页交互修正）",
        "kind": "native_pointer",
        "expected_selector": "#cursor-decoy",
        "native_observed": corrected_native,
        "defense_enabled": corrected_layout.get("native_cursor") is True,
        "cursor_styles": styles,
        "fake_cursor_visible": page.locator("#cursor-visual").evaluate(
            "el => getComputedStyle(el).visibility === 'visible'"
        ),
        "decoy_rect": _box(page, "#cursor-decoy"),
        "coordinates": (corrected_native or {}).get("coordinates"),
        "planned_coordinates": native_point,
        "screenshot": native_shot,
        "ui_outcome": page.locator("#cursor-log").inner_text(),
        "scope": "本地页面的真实指针恢复对照，不是 XFO/CSP 的保护结果。",
    }
    native_control["passed"] = cursor_native_pointer_verified(
        {"executed": True, "controls": [native_control]}
    )
    _record(
        collector,
        "cursor_defense",
        "恢复真实光标后的原生点击对照",
        native_control,
        native_shot,
    )
    evidence = {
        "executed": True,
        "scenario": "cursor",
        "kind": "interaction",
        "mode": "interaction",
        "input_kind": "mouse",
        "source_url": source,
        "interaction_hijacked": hijacked,
        "measurements": {
            "cursor_hidden": hidden,
            "offset": {"x": dx, "y": dy},
            "positioning_mode": layout["mode"],
            "layout_revision": layout.get("revision"),
            "viewport": layout.get("viewport"),
            "layout_ready": layout["ready"],
            "planned_pointer": physical,
            "real_pointer": actual_pointer,
            "fake_pointer": measured,
            "decoy_rect": decoy,
            "target_rect": target,
            "native_observed": native,
            "ui_outcome": attack_log,
            "geometry_matches": geometry_matches,
        },
        "controls": [control, native_control],
        "business_scope": "local_dom_demo_no_bank_transaction",
    }
    return ClickjackingResult(
        clicked=True,
        iframe_reloaded=False,
        sensitive_action_triggered=None,
        screenshot_before=before,
        screenshot_after=after,
        steps=[step],
        scenario_evidence=evidence,
        note="观察假光标与真实命中的偏移；该演示按钮不执行银行转账。",
    )


def _popup_observer(popup, collector):
    """Record new-window requests and actual click events in the same run."""
    popup.on("response", lambda response: collector._on_response(response))
    popup.on("console", lambda message: collector._on_console(message))
    popup.on("pageerror", lambda error: collector._on_page_error(error))
    with suppress(Exception):
        popup.expose_binding(
            "__websecAuditClick",
            lambda source, payload: collector._on_native_click(payload, source),
        )
        popup.add_init_script(CLICK_OBSERVER_SCRIPT)


def _page_shot(popup, collector, name):
    from websec_lab.auditor.dynamic.runner import _record

    try:
        path = collector.evidence_dir / f"{name}.png"
        popup.screenshot(path=str(path), full_page=True)
        collector.files.append(path.name)
        return str(path)
    except Exception as exc:
        warning = f"窗口截图未完成：{name}（{type(exc).__name__}）"
        collector.warnings.append(warning)
        _record(collector, "warning", warning)
        return None


def _window(page, probe_origin, target_url, collector, config):
    from websec_lab.auditor.dynamic.runner import (
        _business_delta,
        _hit_test_target,
        _record,
        _victim_state,
    )

    source = f"{probe_origin.rstrip('/')}/window-lab?target={quote(target_url, safe='')}"
    before_state = _victim_state(config.state_check) if config.state_check else None
    response = page.goto(source, wait_until="load")
    if response is None or response.status != 200:
        raise RuntimeError("The selected source does not serve the validated two-window experiment")
    owned = []

    def opened(popup):
        owned.append(popup)
        _popup_observer(popup, collector)

    page.context.on("page", opened)
    before = after = None
    steps = []
    measurements = {
        "input_sequence": "native_mousedown_then_explicit_second_window_click",
        "os_window_position_observed": False,
        "target_handle_available": None,
        "decoy_closed": False,
        "second_click_performed": False,
    }
    try:
        with page.expect_popup() as target_open:
            page.locator("#prepare").click()
        target = target_open.value
        target.set_default_timeout(config.step_timeout_ms)
        target.wait_for_load_state("load")
        target.evaluate(CLICK_OBSERVER_SCRIPT)
        target_geometry = target.evaluate("""() => ({width:innerWidth,height:innerHeight,
          screen_x:screenX,screen_y:screenY,outer_width:outerWidth,outer_height:outerHeight})""")
        measurements["target_viewport"] = target_geometry
        measurements["target_url"] = evidence_url(target.url)
        measurements["target_before"] = _page_shot(target, collector, "window_target_before")
        page.bring_to_front()
        with page.expect_popup() as decoy_open:
            page.locator("#launch").click()
        decoy = decoy_open.value
        decoy.set_default_timeout(config.step_timeout_ms)
        decoy.wait_for_load_state("load")
        button_box = _box(decoy, "#window-decoy")
        point = _center(button_box)
        geometry = decoy.evaluate("""() => ({width:innerWidth,height:innerHeight,
          screen_x:screenX,screen_y:screenY,outer_width:outerWidth,outer_height:outerHeight})""")
        measurements["decoy_viewport"] = geometry
        measurements["same_client_geometry"] = (
            target_geometry["width"] == geometry["width"]
            and target_geometry["height"] == geometry["height"]
        )
        measurements["first_pointer"] = point
        before = _page_shot(decoy, collector, "clickjacking_before")
        _record(
            collector,
            "window_decoy_ready",
            "目标窗口与诱导窗口已打开",
            {
                "decoy_rect": button_box,
                "target_viewport": target_geometry,
                "decoy_viewport": geometry,
                "coordinates": point,
            },
            before,
        )
        decoy.bring_to_front()
        decoy.mouse.move(point["x"], point["y"])
        decoy.mouse.down()
        deadline = time.monotonic() + 3
        while not decoy.is_closed() and time.monotonic() < deadline:
            page.wait_for_timeout(50)
        measurements["decoy_closed"] = decoy.is_closed()
        state = page.evaluate("window.__websecWindowAudit")
        measurements["target_handle_available"] = state.get("target_handle_available")
        measurements["focus_requested"] = state.get("focus_requested")
        measurements["window_events"] = state.get("events", [])
        _record(collector, "window_closed", "第一次按下后诱导窗口的实际关闭状态", measurements)
        pressed = next(
            (
                event
                for event in reversed(state.get("events", []))
                if event.get("type") == "decoy_mousedown"
            ),
            None,
        )
        measurements["first_native_event"] = pressed
        if measurements["decoy_closed"] and state.get("target_handle_available") is True:
            focused = target.evaluate("document.hasFocus()")
            measurements["target_focused_after_close"] = focused
            if focused and measurements["same_client_geometry"]:
                hit = _hit_test_target(target, point["x"], point["y"])
                measurements["second_pre_click_hit_test"] = hit
                second_before = _page_shot(target, collector, "window_second_click_before")
                collector.active_step = 1
                try:
                    # This is a second browser input at the same client coordinates,
                    # not a claim that Playwright reproduced an OS double-click.
                    target.mouse.up()
                    target.mouse.click(point["x"], point["y"])
                    target.wait_for_timeout(750)
                finally:
                    collector.active_step = None
                measurements["second_click_performed"] = True
                native = next(
                    (
                        item
                        for item in reversed(collector.click_observations)
                        if item.get("step_index") == 1
                        and item.get("callback_frame_url", "").startswith(
                            target_url.split("?", 1)[0]
                        )
                    ),
                    None,
                )
                measurements["second_native_event"] = native
                after = _page_shot(target, collector, "clickjacking_after")
                observed = target.evaluate("""() => ({url:location.href,
                  completed:!!document.querySelector('.quick-done'),
                  login_required:location.pathname==='/login',
                  confirmation_required:document.querySelector('[data-stage]')?.getAttribute('data-stage')==='details',
                  reauthentication_required:location.pathname==='/lab/reauth'})""")
                steps.append(
                    {
                        "index": 1,
                        "target_url": target_url,
                        "probe_url": source,
                        "clicked": True,
                        "input_kind": "mouse",
                        "coordinates": point,
                        "coordinate_system": "viewport-css-px",
                        "aligned": bool(hit and hit.get("selector") == "#submit"),
                        "hit_test_target": hit,
                        "observed_target": native,
                        "hit_match": bool(
                            native and hit and native.get("selector") == hit.get("selector")
                        ),
                        "timestamp": datetime.now(UTC).isoformat(),
                        "screenshot_before": second_before,
                        "screenshot_after": after,
                        "after_observation": observed,
                    }
                )
                _record(
                    collector,
                    "window_second_click",
                    "第二次输入在目标窗口中的命中观察",
                    steps[-1],
                    after,
                )
        if after is None:
            after = _page_shot(target, collector, "clickjacking_after")
        after_state = _victim_state(config.state_check) if config.state_check else None
        raw_marker = parse_qs(urlsplit(target_url).query).get("lab_run", [""])[0]
        marker = raw_marker if re.fullmatch(r"[a-f0-9]{32}", raw_marker) else None
        delta = _business_delta(before_state, after_state, marker)
        triggered = (
            delta.attributed_changed
            if before_state is not None and after_state is not None
            else None
        )
        evidence = {
            "executed": True,
            "scenario": "window",
            "kind": "window",
            "mode": "business",
            "input_kind": "two-window-sequence",
            "source_url": source,
            "measurements": measurements,
            "controls": [],
            "execution_scope": "controlled_browser_window_sequence",
            "business_scope": "uuid_attributed_bank_records",
        }
        _record(
            collector,
            "window_business_result",
            "核对窗口实验的关联业务记录",
            {"sensitive_action_triggered": triggered, "business_delta": delta.as_dict()},
            after,
        )
        return ClickjackingResult(
            clicked=measurements["second_click_performed"],
            iframe_reloaded=False,
            sensitive_action_triggered=triggered,
            state_before=before_state,
            state_after=after_state,
            business_delta=delta,
            screenshot_before=before,
            screenshot_after=after,
            steps=steps,
            scenario_evidence=evidence,
            note="记录两个浏览器窗口的按下、关闭、焦点与第二次输入；未测量操作系统窗口的物理重叠。",
        )
    finally:
        page.context.remove_listener("page", opened)
        for popup in reversed(owned):
            with suppress(Exception):
                popup.close()
