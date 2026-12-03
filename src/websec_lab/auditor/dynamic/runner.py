"""Dynamic audit orchestration (T0703/T0704/T0705/T0709/T0710/T0715).

One call to :func:`run_dynamic_audit` drives a real browser through the
full dynamic verification chain — optional victim login with a saved
session, an embed probe with multi-signal framing verdict, an optional
coordinate-click check whose effect is confirmed against the victim's
local state API — and returns the unified result structure with all
evidence written to disk.
"""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from playwright.sync_api import Page
from werkzeug.serving import make_server

from websec_lab.auditor.dynamic.collectors import (
    EvidenceCollector,
    evidence_url,
    framing_block_markers,
    public_details,
    timeline_event,
)
from websec_lab.auditor.dynamic.models import (
    BusinessDelta,
    ClickjackingResult,
    DynamicAuditResult,
    FrameCheckResult,
    LoginResult,
)
from websec_lab.auditor.dynamic.session import BrowserSession
from websec_lab.auditor.hijack_points import capture_highlighted_points, scan_hijackable_elements
from websec_lab.auditor.origins import parse_origin
from websec_lab.config import repository_root
from websec_lab.transport import is_lab_https, local_get

DEFAULT_EVIDENCE_ROOT = repository_root() / "artifacts" / "auditor"

# Audits against a shared lab target must not interleave: one run's defense
# swap or business write could otherwise be attributed to another run.
_SHARED_TARGET_LOCK = threading.RLock()


def shared_target_lock():
    """Serialize configuration changes and their in-process audit runs."""

    return _SHARED_TARGET_LOCK


class AuditStepError(RuntimeError):
    """Raised when one audit step fails after retries (T0715)."""


def _victim_defense(victim_origin: str, token: str) -> str | None:
    """Current defense profile name via the local test API, or None."""

    try:
        response = local_get(
            f"{victim_origin}/api/test/defense",
            headers={"X-Websec-Test-Token": token},
            timeout=4,
        )
        payload = response.json()
        return str(payload.get("profile")) if response.status_code == 200 else None
    except Exception:  # noqa: BLE001 - optional context, never fatal
        return None


def _probe_origin_available(origin: str) -> tuple[bool, str | None]:
    """Check whether ``origin`` serves the /probe/embed harness entry."""

    probe_url = f"{origin.rstrip('/')}/probe/embed?target=http://127.0.0.1:5100/login"
    try:
        response = local_get(probe_url, timeout=4, allow_redirects=False)
    except Exception as exc:  # noqa: BLE001 - reason is recorded verbatim
        return False, f"探针来源不可达：{type(exc).__name__}"
    if response.status_code != 200:
        return False, f"探针入口返回 HTTP {response.status_code}（{probe_url}）"
    return True, None


@dataclass(slots=True)
class LoginConfig:
    origin: str
    username: str
    password: str


@dataclass(slots=True)
class StateCheckConfig:
    victim_origin: str
    username: str
    token: str


@dataclass(slots=True)
class DynamicAuditConfig:
    target_url: str
    clickjacking: bool = False
    login: LoginConfig | None = None
    state_check: StateCheckConfig | None = None
    browser_channel: str = "chrome"
    viewport_profile: str = "desktop"
    headless: bool = True
    trace: bool = False
    evidence_root: Path = DEFAULT_EVIDENCE_ROOT
    step_timeout_ms: int = 20_000
    poll_timeout_s: float = 10.0
    retries: int = 1
    decoy_text: str = "立即领取"
    harness_port: int = 0
    probe_origin: str | None = None
    scenario: str = "overlay"
    progress: Callable[[str], None] | None = None


def _resolve_evidence_root(root: Path) -> Path:
    return root if root.is_absolute() else root.resolve()


def _start_harness(port: int = 0) -> tuple[str, object]:
    """Serve the auditor probe harness on a loopback port.

    A fixed port lets the harness impersonate a specific lab origin (for
    example the partner loopback origin present in allowlist profiles),
    which is how legitimate-source embedding is verified dynamically.
    """

    from websec_lab.auditor import create_app as create_auditor_app

    app = create_auditor_app(test_config={"TESTING": True})
    server = make_server("127.0.0.1", port, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{server.port}", server


def _retryable(action, attempts: int, step: str):  # type: ignore[no-untyped-def]
    last_error: Exception | None = None
    for _ in range(max(1, attempts)):
        try:
            return action()
        except Exception as exc:  # noqa: BLE001 - step failures are recorded
            last_error = exc
    raise AuditStepError(f"{step} failed after {attempts} attempt(s)") from last_error


def _wait_title_loads(page: Page, minimum: int, timeout_s: float) -> int:
    """Poll the harness title ('loads:N') until the target frame loaded."""

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            title = page.title()
            if title.startswith("loads:"):
                count = int(title.split(":", 1)[1])
                if count >= minimum:
                    return count
        except Exception:  # pragma: no cover - transient during navigation
            pass
        time.sleep(0.2)
    return -1


def _victim_state(check: StateCheckConfig) -> dict[str, object]:
    """Full record snapshot for record-level attribution (round-1 §4)."""

    response = local_get(
        f"{check.victim_origin}/api/test/state/{check.username}",
        headers={"X-Websec-Test-Token": check.token},
        timeout=10,
    )
    response.raise_for_status()
    payload = response.json()
    return {
        "balance_cents": payload["account"]["balance_cents"],
        "transfers": [
            {
                "id": item["id"],
                "recipient": item["recipient"],
                "amount_cents": item["amount_cents"],
                "note": item.get("note", ""),
                "audit_run_id": item.get("audit_run_id"),
                "created_at": item.get("created_at"),
            }
            for item in payload["transfers"]
        ],
        "grants": [
            {
                "id": item["id"],
                "client_name": item["client_name"],
                "scope": item["scope"],
                "active": item.get("active", True),
                "audit_run_id": item.get("audit_run_id"),
                "created_at": item.get("created_at"),
            }
            for item in payload["grants"]
        ],
    }


def _business_delta(
    before: dict[str, object] | None,
    after: dict[str, object] | None,
    audit_run_id: str | None = None,
) -> BusinessDelta:
    """Diff full records so only genuinely new entries are attributed."""

    if before is None or after is None:
        return BusinessDelta(changed=None, note="缺少前后业务快照，无法归因")
    before_transfer_ids = {item["id"] for item in before["transfers"]}
    before_grant_ids = {item["id"] for item in before["grants"]}
    new_transfers = [item for item in after["transfers"] if item["id"] not in before_transfer_ids]
    new_grants = [item for item in after["grants"] if item["id"] not in before_grant_ids]
    after_grant_ids = {item["id"] for item in after["grants"]}
    removed = [gid for gid in before_grant_ids if gid not in after_grant_ids]
    balance_delta = after["balance_cents"] - before["balance_cents"]
    changed = bool(new_transfers or new_grants or removed or balance_delta)
    parts = []
    if new_transfers:
        parts.append(f"新增转账 {len(new_transfers)} 笔")
    if new_grants:
        parts.append(f"新增授权 {len(new_grants)} 项")
    if removed:
        parts.append(f"撤销授权 {len(removed)} 项")
    if balance_delta:
        parts.append(f"余额变化 {balance_delta:+d} 分")
    note = "；".join(parts) if parts else "未观察到业务记录变化"
    attributed_transfers = []
    attributed_grants = []
    unrelated_transfers = []
    unrelated_grants = []
    if audit_run_id is not None:
        attributed_transfers = [
            item for item in new_transfers if item.get("audit_run_id") == audit_run_id
        ]
        attributed_grants = [
            item for item in new_grants if item.get("audit_run_id") == audit_run_id
        ]
        unrelated_transfers = [
            item for item in new_transfers if item.get("audit_run_id") != audit_run_id
        ]
        unrelated_grants = [item for item in new_grants if item.get("audit_run_id") != audit_run_id]
        attributed_changed = bool(attributed_transfers or attributed_grants)
        basis = "audit_run_id"
        if changed and not attributed_changed:
            note += "；变化未关联到本次审计编号"
    else:
        # Older callers retain their isolated-window behavior. Reports expose
        # this basis so it cannot be confused with marker-backed attribution.
        attributed_changed = changed
        basis = "legacy_window"
    return BusinessDelta(
        balance_delta_cents=balance_delta,
        new_transfers=new_transfers,
        new_grants=new_grants,
        removed_grant_ids=removed,
        changed=changed,
        attributed_changed=attributed_changed,
        attribution_basis=basis,
        audit_run_id=audit_run_id,
        attributed_transfers=attributed_transfers,
        attributed_grants=attributed_grants,
        unrelated_transfers=unrelated_transfers,
        unrelated_grants=unrelated_grants,
        note=note,
    )


def _perform_login(page: Page, config: LoginConfig, timeout_ms: int) -> str:
    page.goto(f"{config.origin}/login", wait_until="domcontentloaded")
    page.get_by_label("用户名").fill(config.username)
    page.get_by_label("密码").fill(config.password)
    page.get_by_role("button", name="登录").click()
    page.get_by_role("heading", name=f"你好，{config.username}").wait_for(timeout=timeout_ms)
    return page.url


def _check_framing(
    page: Page,
    probe_origin: str,
    target_url: str,
    collector: EvidenceCollector,
    config: DynamicAuditConfig,
) -> FrameCheckResult:
    console_before = len(collector.console)
    documents_before = len(collector.documents)
    page.goto(
        f"{probe_origin}/probe/embed?target={quote(target_url)}&variant=visible",
        wait_until="domcontentloaded",
    )
    loads = _wait_title_loads(page, 1, config.poll_timeout_s)
    console_texts = [entry.text for entry in collector.console[console_before:]]
    blocked_by = framing_block_markers(console_texts)

    # iframe load fires even for blocked/error documents. Inspect the actual
    # child document through Playwright and require a successful HTTP response.
    document = None
    loaded_url = None
    for frame in page.frames:
        if frame == page.main_frame or not frame.url.startswith(("http://", "https://")):
            continue
        try:
            if frame.evaluate("document.readyState") not in {"interactive", "complete"}:
                continue
        except Exception:
            continue
        loaded_url = frame.url
        document = next(
            (
                item
                for item in reversed(collector.documents[documents_before:])
                if item["url"] == frame.url
            ),
            None,
        )
        if document is not None:
            break

    if blocked_by:
        verdict = "blocked"
    elif document is not None and 200 <= int(document["status"]) < 300:
        verdict = "allowed"
    elif _busted_out(page, probe_origin):
        # A frame-busting script navigated the top window away from the
        # harness: embedding itself succeeded, the countermeasure fired
        # afterwards, so the framing verdict is "allowed".
        verdict = "allowed"
    else:
        verdict = "unknown"

    screenshot = collector.screenshot("framing_probe")
    policy_response = document or next(
        (
            item
            for item in reversed(collector.documents[documents_before:])
            if parse_origin(str(item["url"])) == parse_origin(target_url)
            and not 300 <= int(item["status"]) < 400
        ),
        None,
    )
    signals = {
        "iframe_loads_observed": max(loads, 0),
        "load_signal_timed_out": loads < 0,
        "busted_out": verdict == "allowed" and loads < 0,
        "console_block_markers": blocked_by,
        "csp_violations": len(collector.csp_violations),
        "loaded_frame_url": loaded_url,
        "document_response": policy_response,
    }
    return FrameCheckResult(
        ancestor=probe_origin,
        verdict=verdict,
        blocked_by=blocked_by,
        signals=signals,
        screenshot=screenshot,
    )


def _busted_out(page: Page, probe_origin: str) -> bool:
    """True when the harness page was navigated away by the embedded page."""

    try:
        return not page.url.startswith(probe_origin)
    except Exception:  # pragma: no cover - page may be mid-navigation
        return False


def _scan_hijack_points(
    page: Page,
    config: DynamicAuditConfig,
    collector: EvidenceCollector,
) -> tuple[list[dict[str, object]], str | None]:
    """Open the target top-level and record where a hijacked click would land.

    Round-2 §1: the run keeps a JSON snapshot of the candidate controls
    (URL, timestamp, basis, geometry) next to the numbered screenshot so the
    table indexes and screenshot labels stay in sync.
    """

    page.goto(config.target_url, wait_until="load", timeout=config.step_timeout_ms)
    points = scan_hijackable_elements(page)
    viewport = page.viewport_size or {"width": 0, "height": 0}
    snapshot = {
        "url": page.url,
        "captured_at": time.time(),
        "viewport": {"width": viewport["width"], "height": viewport["height"]},
        "coordinate_system": "viewport-css-px",
        "phase": "before_business",
        "count": len(points),
        "points": points,
    }
    (Path(collector.evidence_dir) / "hijack_points.json").write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    if not points:
        return [], None
    screenshot = Path(collector.evidence_dir) / "hijack_points.png"
    captured = capture_highlighted_points(page, points, screenshot)
    return points, str(screenshot) if captured else None


def _align_click_to_target(page: Page, decoy_box: dict[str, float]) -> bool:
    """Shift the probe iframe so the victim's action button sits under the decoy.

    The harness centres the iframe on the decoy, but the victim's submit button
    is not at the page centre (header + card layout), so a centred click lands
    on empty space and every audit reported "clicked, no business change".
    """

    frame = None
    for candidate in page.frames:
        if candidate is page.main_frame:
            continue
        if "/lab/" in candidate.url:
            frame = candidate
            break
    if frame is None:
        return False

    handle = None
    for selector in ("#submit", "button[type=submit]", "button"):
        with suppress(Exception):
            handle = frame.query_selector(selector)
        if handle is not None:
            break
    if handle is None:
        return False

    box = handle.bounding_box()
    if box is None:
        return False

    target_x = decoy_box["x"] + decoy_box["width"] / 2
    target_y = decoy_box["y"] + decoy_box["height"] / 2
    dx = target_x - (box["x"] + box["width"] / 2)
    dy = target_y - (box["y"] + box["height"] / 2)
    if abs(dx) < 2 and abs(dy) < 2:
        return True

    page.evaluate(
        """([shiftX, shiftY]) => {
            const frame = document.getElementById('target-frame');
            if (!frame) return;
            frame.style.transform = 'translate(' + shiftX + 'px,' + shiftY + 'px)';
        }""",
        [dx, dy],
    )
    page.wait_for_timeout(150)
    return True


def _record(
    collector: EvidenceCollector,
    kind: str,
    title: str,
    details: dict[str, object] | None = None,
    screenshot: str | None = None,
) -> None:
    """Keep optional evidence compatible with older collector adapters."""
    timeline = getattr(collector, "timeline", None)
    if isinstance(timeline, list):
        timeline_event(timeline, collector.phase, kind, title, details, screenshot=screenshot)


def _hit_test_target(page: Page, x: float, y: float) -> dict[str, object] | None:
    """Observe the element under the planned coordinate; this is not a click event."""
    script = """([x,y]) => {
        const el = document.elementFromPoint(x,y);
        if (!el) return null;
        const submit = el.tagName === 'INPUT' && ['submit','button'].includes(el.type);
        return {selector:el.id ? '#' + CSS.escape(el.id) : el.tagName.toLowerCase(),
          tag:el.tagName.toLowerCase(), type:el.getAttribute('type'),
          text:(submit ? el.value : el.tagName === 'INPUT' ? '' : el.textContent || '')
            .trim().slice(0,120)};
    }"""
    try:
        top = page.evaluate(script, [x, y])
        if not isinstance(top, dict):
            return None
        if top.get("tag") != "iframe":
            return {**top, "frame_url": evidence_url(page.url), "basis": "pre_click_hit_test"}
        for frame in page.frames:
            if frame == page.main_frame:
                continue
            with suppress(Exception):
                element = frame.frame_element()
                box = element.bounding_box()
                if not box or not (
                    box["x"] <= x <= box["x"] + box["width"]
                    and box["y"] <= y <= box["y"] + box["height"]
                ):
                    continue
                border = element.evaluate("el => ({x:el.clientLeft,y:el.clientTop})")
                observed = frame.evaluate(
                    script, [x - box["x"] - border["x"], y - box["y"] - border["y"]]
                )
                if isinstance(observed, dict):
                    return public_details(
                        {**observed, "frame_url": frame.url, "basis": "pre_click_hit_test"}
                    )
        return {**top, "frame_url": evidence_url(page.url), "basis": "pre_click_hit_test"}
    except Exception:
        return None


def _after_observation(page: Page, target_url: str) -> dict[str, object] | None:
    """Record explicit post-click target DOM markers without reading form values."""
    try:
        for frame in page.frames:
            if frame == page.main_frame or not frame.url.startswith(("http://", "https://")):
                continue
            if parse_origin(frame.url) != parse_origin(target_url):
                continue
            observed = frame.evaluate("""() => {
                const card = document.querySelector('[data-quick-page]');
                return {quick_page:card?.getAttribute('data-quick-page') || null,
                    stage:card?.getAttribute('data-stage') || null,
                    heading:document.querySelector('h1,h2')?.textContent
                        .trim().slice(0,120) || null,
                    completed:!!document.querySelector('.quick-done')};
            }""")
            if not isinstance(observed, dict):
                continue
            path = urlsplit(frame.url).path
            stage = parse_qs(urlsplit(frame.url).query).get("stage", [""])[0]
            known_quick_page = observed.get("quick_page") in {"transfer", "grant"}
            observed.update(
                url=evidence_url(frame.url),
                confirmation_required=(
                    bool(
                        not observed["completed"]
                        and (observed.get("stage") == "details" or stage == "2")
                    )
                    if known_quick_page
                    else None
                ),
                reauthentication_required=(
                    True
                    if observed.get("quick_page") == "reauth" or path == "/lab/reauth"
                    else False if known_quick_page else None
                ),
                login_required=path == "/login",
            )
            return observed
    except Exception:
        pass
    return None


def _click_screenshot(collector: EvidenceCollector, name: str) -> str | None:
    try:
        return collector.screenshot(name)
    except Exception as exc:
        warning = f"点击截图未完成：{name}（{type(exc).__name__}）"
        warnings = getattr(collector, "warnings", None)
        if isinstance(warnings, list):
            warnings.append(warning)
        _record(collector, "warning", warning)
        return None


def _mechanism_snapshot(page: Page) -> dict[str, object]:
    """Measure the rendered mechanism without exporting form values."""
    return page.evaluate("""() => {
      const read = selector => {
        const el = document.querySelector(selector);
        if (!el) return null;
        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        return {x:r.x,y:r.y,width:r.width,height:r.height,
          display:s.display,visibility:s.visibility,opacity:Number(s.opacity),
          pointer_events:s.pointerEvents,position:s.position,
          sandbox:el.tagName === 'IFRAME' ? el.getAttribute('sandbox') : null};
      };
      return {decoy_rect:read('#decoy-button'),frame_rect:read('#target-frame'),
        clip_rect:read('#clip-window'),scroll_y:scrollY,
        scroll_active:document.querySelector('#target-frame')?.dataset.scrollActive ?? null,
        viewport:{width:innerWidth,height:innerHeight}};
    }""")


def _action_rect(page: Page) -> dict[str, float] | None:
    for frame in page.frames:
        if frame is page.main_frame or "/lab/" not in frame.url:
            continue
        with suppress(Exception):
            action = frame.query_selector("#submit,button[type=submit],input[type=submit]")
            if action is not None:
                return action.bounding_box()
    return None


def _check_clickjacking(
    page: Page,
    probe_origin: str,
    target_url: str,
    collector: EvidenceCollector,
    config: DynamicAuditConfig,
) -> ClickjackingResult:
    state_before: dict[str, int] | None = None
    if config.state_check is not None:
        state_before = _victim_state(config.state_check)
        _record(
            collector,
            "state_before",
            "读取点击前业务快照",
            {
                "balance_cents": state_before.get("balance_cents"),
                "transfer_count": len(state_before.get("transfers") or []),
                "grant_count": len(state_before.get("grants") or []),
            },
        )

    if config.scenario in {"cursor", "window"}:
        from websec_lab.auditor.dynamic.special_scenarios import run_special_scenario

        return run_special_scenario(page, probe_origin, target_url, collector, config)
    if config.scenario not in {"overlay", "clip", "multistep", "bust", "scroll", "tap"}:
        raise ValueError(f"Unsupported click scenario: {config.scenario}")
    targets = (
        [target_url.replace("/lab/quick-transfer", "/lab/quick-grant"), target_url]
        if config.scenario == "multistep"
        else [target_url]
    )
    screenshot_before = None
    loads = 0
    clicked = False
    busted_out = False
    steps: list[dict[str, object]] = []
    for index, step_target in enumerate(targets):
        variant = (
            config.scenario if config.scenario in {"clip", "bust", "scroll", "tap"} else "overlay"
        )
        page.goto(
            f"{probe_origin}/probe/embed?target={quote(step_target)}"
            f"&variant={variant}&opacity=0.01&decoy={quote(config.decoy_text)}",
            wait_until="load",
        )
        _wait_title_loads(page, 1, config.poll_timeout_s)
        if _busted_out(page, probe_origin):
            # Navigating the top page removes the misleading interface. Do not
            # click the now-visible bank page or classify this as a tool error.
            if parse_origin(page.url) != parse_origin(step_target):
                raise AuditStepError("probe navigated to an unexpected origin")
            busted_out = True
            _record(
                collector,
                "frame_busting",
                "目标移除了诱导界面，未执行点击",
                {
                    "url": page.url,
                    "target_url": step_target,
                },
            )
            break
        decoy = page.locator("#decoy-button")
        if not decoy.count():
            raise AuditStepError("decoy button not found in attack harness")
        scroll_control = None
        if config.scenario == "scroll":
            before_scroll = _mechanism_snapshot(page)
            before_scroll_shot = _click_screenshot(collector, "scroll_before")
            destination = decoy.evaluate(
                "el => el.getBoundingClientRect().top + scrollY - innerHeight / 2"
            )
            page.mouse.move(32, 200)
            page.mouse.wheel(0, max(1, destination))
            page.wait_for_function(
                "document.querySelector('#target-frame').dataset.scrollActive === 'true'",
                timeout=config.step_timeout_ms,
            )
            scroll_control = {
                "before": before_scroll,
                "after": _mechanism_snapshot(page),
                "wheel_delta_y": max(1, destination),
            }
            _record(
                collector,
                "scroll_activation",
                "滚动后覆盖层进入操作位置",
                scroll_control,
                before_scroll_shot,
            )
        else:
            decoy.scroll_into_view_if_needed()
        box = decoy.bounding_box()
        if box is None:
            raise AuditStepError("decoy button has no rendered geometry")
        if is_lab_https(target_url):
            page.wait_for_timeout(1_200)
        aligned = _align_click_to_target(page, box)
        box = decoy.bounding_box() or box
        coordinates = {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2}
        hit_test = _hit_test_target(page, coordinates["x"], coordinates["y"])
        mechanism = _mechanism_snapshot(page)
        mechanism["action_rect"] = _action_rect(page)
        if scroll_control is not None:
            mechanism["scroll_control"] = scroll_control
        step_before = _click_screenshot(
            collector, "clickjacking_before" if index == 0 else f"click_step_{index + 1}_before"
        )
        if index == 0:
            screenshot_before = step_before
        step = {
            "index": index + 1,
            "target_url": evidence_url(step_target),
            "probe_url": evidence_url(page.url),
            "clicked": False,
            "aligned": aligned,
            "coordinates": coordinates,
            "coordinate_system": "viewport-css-px",
            "hit_test_target": hit_test,
            "observed_target": None,
            "hit_match": None,
            "timestamp": datetime.now(UTC).isoformat(),
            "frame_url": hit_test.get("frame_url") if hit_test else None,
            "screenshot_before": step_before,
            "screenshot_after": None,
            "after_observation": None,
            "input_kind": "touch" if config.scenario == "tap" else "mouse",
            "mechanism": mechanism,
        }
        observations = getattr(collector, "click_observations", [])
        start_observation = len(observations) if isinstance(observations, list) else 0
        collector.active_step = index + 1
        _record(collector, "click_planned", f"第 {index + 1} 步：实际点击前画面", step, step_before)
        try:
            if config.scenario == "tap":
                page.touchscreen.tap(coordinates["x"], coordinates["y"])
            else:
                page.mouse.click(coordinates["x"], coordinates["y"])
            clicked = True
            step["clicked"] = True
            page.wait_for_timeout(750)
        finally:
            collector.active_step = None
        if isinstance(observations, list):
            recorded = [
                item
                for item in observations[start_observation:]
                if item.get("step_index") == index + 1
            ]
            if recorded:
                step["observed_target"] = recorded[-1]
                step["native_input_events"] = recorded
                if hit_test and hit_test.get("tag") != "iframe":
                    step["hit_match"] = hit_test.get("selector") == recorded[-1].get(
                        "selector"
                    ) and hit_test.get("frame_url") == recorded[-1].get("frame_url")
        step["after_observation"] = _after_observation(page, step_target)
        step["screenshot_after"] = _click_screenshot(collector, f"click_step_{index + 1}_after")
        steps.append(step)
        _record(
            collector,
            "click_completed",
            f"第 {index + 1} 步：点击后实际观察",
            step,
            step["screenshot_after"],
        )
        with suppress(Exception):
            loads = int(page.title().split(":", 1)[1])
    screenshot_after = _click_screenshot(collector, "clickjacking_after")

    state_after: dict[str, object] | None = None
    if config.state_check is not None:
        state_after = _victim_state(config.state_check)

    marker = parse_qs(urlsplit(target_url).query).get("lab_run", [""])[0]
    audit_run_id = marker if re.fullmatch(r"[a-f0-9]{32}", marker) else None
    delta = _business_delta(state_before, state_after, audit_run_id)
    triggered: bool | None = None
    if state_before is not None and state_after is not None:
        triggered = delta.attributed_changed
    _record(
        collector,
        "business_result",
        "核对本次关联业务记录",
        {
            "sensitive_action_triggered": triggered,
            "balance_delta_cents": delta.balance_delta_cents,
            "attribution_basis": delta.attribution_basis,
            "audit_run_id": delta.audit_run_id,
            "transfer_ids": [item.get("id") for item in delta.attributed_transfers],
            "grant_ids": [item.get("id") for item in delta.attributed_grants],
        },
        screenshot_after,
    )

    return ClickjackingResult(
        clicked=clicked,
        iframe_reloaded=loads >= 2,
        sensitive_action_triggered=triggered,
        state_before=state_before,
        state_after=state_after,
        business_delta=delta,
        screenshot_before=screenshot_before,
        screenshot_after=screenshot_after,
        scenario_evidence={
            "executed": True,
            "scenario": config.scenario,
            "kind": "iframe",
            "mode": "business",
            "input_kind": "touch" if config.scenario == "tap" else "mouse",
            "source_url": evidence_url(page.url),
            "measurements": {"steps": steps, "busted_out": busted_out},
            "controls": [],
        },
        steps=steps,
        note=(
            "frame-busting navigated the top page; misleading interface removed before click"
            if busted_out
            else (
                f"scenario={config.scenario}; steps={len(targets)}; {delta.note}"
                if loads >= 2
                else f"scenario={config.scenario}; 未观察到点击后的提交跳转；{delta.note}"
            )
        ),
    )


def run_dynamic_audit(config: DynamicAuditConfig) -> DynamicAuditResult:
    """Execute one dynamic audit and persist all evidence."""

    with _SHARED_TARGET_LOCK:
        return _run_dynamic_audit_locked(config)


def _run_dynamic_audit_locked(config: DynamicAuditConfig) -> DynamicAuditResult:
    """Serialized implementation: one audit per shared lab target at a time."""

    if config.scenario == "tap" and config.viewport_profile != "mobile":
        config = replace(config, viewport_profile="mobile")
    defense_context = config.state_check
    if config.scenario == "cursor":
        config = replace(config, login=None, state_check=None)
    run_id = uuid.uuid4().hex[:12]
    evidence_dir = _resolve_evidence_root(config.evidence_root) / run_id
    evidence_dir.mkdir(parents=True, exist_ok=True)

    result = DynamicAuditResult(
        run_id=run_id,
        target_url=config.target_url,
        evidence_dir=str(evidence_dir),
        scenario=config.scenario,
    )
    result.requested_probe_origin = config.probe_origin
    timeline_event(
        result.timeline,
        "startup",
        "run_started",
        "开始真实浏览器审计",
        {
            "target_url": config.target_url,
            "scenario": config.scenario,
            "requested_origin": config.probe_origin,
            "browser": config.browser_channel,
            "viewport": config.viewport_profile,
            "click_requested": config.clickjacking,
        },
    )

    # Defense context snapshot at start (round-1 §4); compared again at the end.
    if defense_context is not None:
        result.defense_before = _victim_defense(
            defense_context.victim_origin, defense_context.token
        )

    harness_origin = ""
    harness_server = None
    session: BrowserSession | None = None

    def _fail(step: str, error: Exception) -> None:
        result.errors.append(f"{step}: {error!r}")
        timeline_event(
            result.timeline,
            step,
            "error",
            "本阶段未完整执行",
            {
                "step": step,
                "error_type": type(error).__name__,
            },
        )
        if collector is not None:
            with suppress(Exception):
                collector.preserve_failure(step, error)

    collector: EvidenceCollector | None = None

    def phase(name: str) -> None:
        if collector is not None:
            collector.phase = name
        timeline_event(
            result.timeline,
            name,
            "phase",
            {
                "login": "登录测试账户",
                "framing": "验证第三方嵌入",
                "hijack_points": "采集候选操作控件",
                "click": "执行坐标点击与业务核验",
            }.get(name, name),
        )
        if config.progress is not None:
            config.progress(name)

    try:
        if config.probe_origin is not None:
            from websec_lab.auditor.fetch import is_local_target

            if not is_local_target(config.probe_origin):
                raise ValueError("Probe must be a local lab origin")
            available, reason = _probe_origin_available(config.probe_origin)
            if not available:
                # Requested origin cannot host the probe: keep the run, mark
                # the source verification as not completed with the reason.
                result.probe_unavailable_reason = reason
                result.probe_origin_match = False
                result.session_status = "unconfirmed"
                result.session_evidence = {"reason": reason}
                raise AuditStepError(reason)
            harness_origin = config.probe_origin.rstrip("/")
            result.probe_origin_match = True
        elif is_lab_https(config.target_url):
            harness_origin = "https://audit.test:8443"
            result.probe_origin_match = None
        else:
            harness_origin, harness_server = _start_harness(config.harness_port)
            result.probe_origin_match = None
        result.probe_origin = harness_origin

        session = BrowserSession(
            channel=config.browser_channel,
            viewport_profile=config.viewport_profile,
            headless=config.headless,
            trace_enabled=config.trace,
            https_lab=is_lab_https(config.target_url),
        )
        session.start()
        page = session.page
        page.set_default_timeout(config.step_timeout_ms)
        result.browser = {
            **session.resolved.describe(),
            "headless": config.headless,
            "version": session.version,
        }
        result.viewport = session.viewport_description()

        collector = EvidenceCollector(page=page, evidence_dir=evidence_dir)
        collector.timeline = result.timeline
        observation_error = getattr(collector, "interaction_recording_error", None)
        if config.clickjacking and isinstance(observation_error, str):
            result.warnings.append("原生点击事件监听未启用：" + observation_error)

        # Optional login with persisted session state (T0703).
        if config.login is not None:
            try:
                phase("login")
                final_url = _retryable(
                    lambda: _perform_login(page, config.login, config.step_timeout_ms),
                    config.retries,
                    "login",
                )
                storage_state = collector.save_storage_state()
                result.login = LoginResult(
                    performed=True,
                    username=config.login.username,
                    storage_state=storage_state,
                    final_url=final_url,
                    success=True,
                )
                result.session_status = "logged_in"
                result.session_evidence = {
                    "login_final_url": final_url,
                    "storage_state": storage_state,
                }
                _record(
                    collector,
                    "login_completed",
                    "浏览器完成测试账户登录",
                    {
                        "username": config.login.username,
                        "final_url": final_url,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                _fail("login", exc)
                result.login = LoginResult(
                    performed=True, username=config.login.username, success=False
                )
                result.session_status = "login_failed"

        # Framing probe with multi-signal verdict (T0704/T0705/T0709).
        if not result.errors and config.scenario not in {"cursor", "window"}:
            try:
                phase("framing")
                result.framing = _retryable(
                    lambda: _check_framing(
                        page, harness_origin, config.target_url, collector, config
                    ),
                    config.retries,
                    "framing_probe",
                )
                loaded = str((result.framing.signals or {}).get("loaded_frame_url") or "")
                if result.framing.verdict == "allowed" and "/login" in loaded:
                    # Embedded document redirected to the login page: the
                    # embedding request did not carry the target session.
                    if result.session_status == "logged_in":
                        result.session_status = "login_page_embedded"
                        result.session_evidence = {
                            **result.session_evidence,
                            "loaded_frame_url": loaded,
                            "note": "嵌入成功但文档被重定向到登录页，嵌入请求未携带目标账户会话",
                        }
                    else:
                        result.session_status = "login_page_embedded"
                        result.session_evidence = {
                            "loaded_frame_url": loaded,
                            "note": "嵌入成功但文档为登录页，未提供登录条件",
                        }
                elif (
                    result.session_status == "not_attempted" and result.framing.verdict == "allowed"
                ):
                    result.session_status = "unconfirmed"
                    result.session_evidence = {
                        "note": "未执行登录，且嵌入文档不是登录页，无法确认会话状态"
                    }
                document = result.framing.signals.get("document_response") or {}
                result.final_url = loaded or document.get("url")
                result.final_url_stage = "framing_probe"
                _record(
                    collector,
                    "framing_result",
                    "记录浏览器实际嵌入结果",
                    {
                        "verdict": result.framing.verdict,
                        "blocked_by": result.framing.blocked_by,
                        "loaded_frame_url": loaded,
                        "session_status": result.session_status,
                        "actual_origin": harness_origin,
                    },
                    result.framing.screenshot,
                )
            except Exception as exc:  # noqa: BLE001
                _fail("framing_probe", exc)

        # Candidate controls are read-only evidence from before the action.
        # A separate page preserves the main probe and its console evidence.
        if not result.errors and config.scenario not in {"cursor", "probe"}:
            candidate_page = None
            try:
                phase("hijack_points")
                candidate_page = page.context.new_page()
                candidate_page.set_default_timeout(config.step_timeout_ms)
                result.hijack_points, result.hijack_screenshot = _retryable(
                    lambda: _scan_hijack_points(candidate_page, config, collector),
                    config.retries,
                    "hijack_points",
                )
                if result.hijack_points and result.hijack_screenshot is None:
                    result.warnings.append("候选控件已记录，但标注截图未完成")
                _record(
                    collector,
                    "candidate_controls",
                    "记录点击前候选控件",
                    {
                        "count": len(result.hijack_points),
                        "basis": "read_only_candidate_scan",
                    },
                    result.hijack_screenshot,
                )
            except Exception as exc:  # noqa: BLE001 - auxiliary evidence
                result.warnings.append(f"候选控件扫描未完成：{exc!r}")
            finally:
                if candidate_page is not None:
                    with suppress(Exception):
                        candidate_page.close()

        # Coordinate click + business-state verification (T0710).
        # Business-changing steps are NOT retried: a retry could re-submit an
        # already-committed sensitive action and double the recorded effect.
        if config.clickjacking and config.scenario != "probe" and not result.errors:
            try:
                phase("click")
                result.clickjacking = _retryable(
                    lambda: _check_clickjacking(
                        page, harness_origin, config.target_url, collector, config
                    ),
                    1,
                    "clickjacking",
                )
                result.scenario_evidence = dict(result.clickjacking.scenario_evidence)
                if config.scenario == "bust" and result.framing is not None:
                    result.scenario_evidence.setdefault("controls", []).append(
                        {
                            "label": "普通 iframe 嵌入",
                            "framing": result.framing.as_dict(),
                            "clicked": False,
                        }
                    )
            except Exception as exc:  # noqa: BLE001
                _fail("clickjacking", exc)

    except Exception as exc:  # noqa: BLE001 - browser/harness startup failures
        _fail("startup", exc)
    finally:
        if config.scenario == "probe":
            result.scenario_evidence = {
                "executed": result.framing is not None,
                "scenario": "probe",
                "kind": "framing",
                "mode": "framing",
                "input_kind": "none",
                "source_url": result.probe_origin,
                "measurements": {"framing": result.framing.as_dict() if result.framing else None},
                "controls": [],
            }
        if result.scenario_evidence:
            result.scenario_evidence = public_details(result.scenario_evidence)
            if result.clickjacking is not None:
                result.clickjacking.scenario_evidence = dict(result.scenario_evidence)
            (evidence_dir / "scenario_evidence.json").write_text(
                json.dumps(result.scenario_evidence, indent=2, ensure_ascii=False), encoding="utf-8"
            )
        if config.trace and session is not None:
            try:
                trace_path = evidence_dir / "trace.zip"
                session.stop_tracing(trace_path)
                if trace_path.is_file():
                    result.trace_path = str(trace_path)
                    result.evidence_files.append("trace.zip")
            except Exception as exc:
                result.warnings.append("本机调试 Trace 未保存：" + type(exc).__name__)
        if defense_context is not None:
            result.defense_after = _victim_defense(
                defense_context.victim_origin, defense_context.token
            )
            if result.defense_before is not None and result.defense_after is not None:
                result.defense_changed_during_run = result.defense_before != result.defense_after
        collector_warnings = getattr(collector, "warnings", None)
        if isinstance(collector_warnings, list):
            result.warnings.extend(collector_warnings)
        timeline_event(
            result.timeline,
            "report",
            "run_finished",
            "本次动态验证结束",
            {
                "errors": len(result.errors),
                "warnings": len(result.warnings),
                "framing": result.framing.verdict if result.framing else "unknown",
                "business": (
                    result.clickjacking.sensitive_action_triggered if result.clickjacking else None
                ),
            },
        )
        if collector is not None:
            try:
                collector.dump_logs()
                result.evidence_files.extend(
                    sorted(path.name for path in evidence_dir.iterdir() if path.is_file())
                )
                result.console_count = len(collector.console)
                result.network_count = len(collector.network)
                result.network_truncated = collector.network_truncated
                result.csp_violations = list(collector.csp_violations)
                result.page_errors = list(collector.page_errors)
            except Exception:  # pragma: no cover - evidence dump is best-effort
                pass
        if session is not None:
            session.close()
        if harness_server is not None:
            harness_server.shutdown()

    result.finished_at = datetime.now(UTC).isoformat()
    result.evidence_files = sorted(set(result.evidence_files) | {"result.json"})
    result.to_json_file(evidence_dir / "result.json")
    return result
