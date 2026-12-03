"""Persistent, isolated browser experiment batches for the audit console.

Every case owns fresh services, browser context and database. The ordinary
5100/5200/5300 demonstration is never reset or reconfigured by this runner.
"""

from __future__ import annotations

import csv
import io
import json
import math
import socket
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from werkzeug.serving import make_server

from websec_lab.auditor.dynamic.collectors import EvidenceCollector, framing_block_markers
from websec_lab.auditor.dynamic.models import (
    ClickjackingResult,
    DynamicAuditResult,
    FrameCheckResult,
    LoginResult,
)
from websec_lab.auditor.dynamic.runner import (
    LoginConfig,
    StateCheckConfig,
    _business_delta,
    _perform_login,
)
from websec_lab.auditor.dynamic.session import BrowserSession
from websec_lab.auditor.report import (
    CombinedReport,
    run_combined_audit,
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from websec_lab.auditor.scenarios import SCENARIOS as AUDIT_SCENARIOS
from websec_lab.browser import discover_browsers
from websec_lab.config import LabSettings
from websec_lab.defense import load_defense_settings
from websec_lab.extensions import db
from websec_lab.transport import local_get

SCENARIOS = {name: spec["label"] for name, spec in AUDIT_SCENARIOS.items()}
SOURCES = {
    "attacker": "攻击者来源",
    "same-origin": "银行同源边界对照",
    "partner": "合作方来源边界对照",
}
VIEWPORTS = {"desktop": "桌面 1280×900", "mobile": "移动视口 390×844"}
MAX_CASES = 360
MAX_TRACE_CASES = 36
TERMINAL = {"done", "partial", "failed", "cancelled", "interrupted"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def profile_choices() -> list[dict[str, str]]:
    """HTTPS-only cookie profiles belong to the separate HTTPS matrix."""
    settings = load_defense_settings()
    return [
        {"name": name, "description": item.description}
        for name, item in settings.profiles.items()
        if not item.cookie_secure
    ]


def browser_choices() -> list[dict[str, str]]:
    choices = {}
    for item in discover_browsers():
        if item.channel not in {"chrome", "msedge", "firefox"}:
            continue
        previous = choices.get(item.channel)
        if previous is None or (
            previous.source == "playwright-cache" and item.source != "playwright-cache"
        ):
            choices[item.channel] = item
    return [{"channel": item.channel, "name": item.name} for item in choices.values()]


@dataclass(frozen=True, slots=True)
class BatchSpec:
    profiles: tuple[str, ...] = ("none", "xfo-deny", "csp-partner-allowlist")
    scenarios: tuple[str, ...] = ("overlay",)
    browsers: tuple[str, ...] = ("chrome",)
    viewports: tuple[str, ...] = ("desktop",)
    repeats: int = 1
    include_legit: bool = True
    include_normal: bool = True
    trace: bool = False
    sources: tuple[str, ...] = ("attacker",)

    def validate(self) -> None:
        permitted = {item["name"] for item in profile_choices()}
        installed = {item["channel"] for item in browser_choices()}
        for label, selected, allowed in (
            ("防御配置", self.profiles, permitted),
            ("攻击场景", self.scenarios, set(SCENARIOS)),
            ("浏览器", self.browsers, installed),
            ("视口", self.viewports, set(VIEWPORTS)),
            ("嵌入来源", self.sources, set(SOURCES)),
        ):
            if not selected or len(selected) != len(set(selected)) or not set(selected) <= allowed:
                raise ValueError(f"{label}为空、重复或包含不可用选项")
        if isinstance(self.repeats, bool) or not isinstance(self.repeats, int):
            raise ValueError("重复次数必须为整数")
        if not 1 <= self.repeats <= 5:
            raise ValueError("重复次数应为 1–5")
        if self.case_count > MAX_CASES:
            raise ValueError(f"共 {self.case_count} 例，超过单批上限 {MAX_CASES}；请分批运行")
        if self.trace and self.case_count > MAX_TRACE_CASES:
            raise ValueError(f"录制 Trace 的批次最多 {MAX_TRACE_CASES} 例")
        if set(self.scenarios) & {"cursor", "window"}:
            if self.sources != ("attacker",):
                raise ValueError("光标和双窗口场景需使用攻击者来源，不能与其他来源组合")
            if self.viewports != ("desktop",):
                raise ValueError("光标和双窗口场景使用桌面视口，请与移动触摸场景分批运行")
        if "tap" in self.scenarios and self.viewports != ("mobile",):
            raise ValueError("触摸劫持场景需选择移动视口，请与桌面专属场景分批运行")

    @property
    def case_count(self) -> int:
        per_condition = (
            len(self.scenarios) * len(self.sources)
            + int(self.include_legit)
            + int(self.include_normal)
        )
        return math.prod(
            (
                len(self.profiles),
                len(self.browsers),
                len(self.viewports),
                self.repeats,
                per_condition,
            )
        )

    def cases(self) -> list[dict[str, Any]]:
        result = []
        for profile in self.profiles:
            for browser in self.browsers:
                for viewport in self.viewports:
                    for repeat in range(1, self.repeats + 1):
                        kinds = [
                            ("attack", scenario, source)
                            for source in self.sources
                            for scenario in self.scenarios
                        ]
                        if self.include_legit:
                            kinds.append(("legit", "partner-payment", "partner"))
                        if self.include_normal:
                            kinds.append(("normal", "direct-payment", "direct"))
                        for kind, scenario, source in kinds:
                            result.append(
                                {
                                    "case_id": f"c{len(result) + 1:04d}",
                                    "kind": kind,
                                    "profile": profile,
                                    "scenario": scenario,
                                    "browser": browser,
                                    "viewport": viewport,
                                    "repeat": repeat,
                                    "source": source,
                                }
                            )
        return result


@contextmanager
def isolated_lab(base: LabSettings, profile: str) -> Iterator[dict[str, Any]]:
    """Keep reservations until immediately before binding each HTTP server."""
    from websec_lab.attacker import create_app as attacker_app
    from websec_lab.partner import create_app as partner_app
    from websec_lab.victim import create_app as victim_app
    from websec_lab.victim.services import seed_lab_data

    reservations: dict[str, socket.socket] = {}
    servers = []
    threads = []
    victim = None
    with TemporaryDirectory(prefix="websec-batch-") as temporary:
        workspace = Path(temporary)
        try:
            for name in ("victim", "attacker", "partner", "auditor"):
                sock = socket.socket()
                sock.bind(("127.0.0.1", 0))
                reservations[name] = sock
            services = {
                name: replace(
                    base.service(name),
                    host="127.0.0.1",
                    port=sock.getsockname()[1],
                    public_origin=f"http://127.0.0.1:{sock.getsockname()[1]}",
                )
                for name, sock in reservations.items()
            }
            settings = replace(
                base,
                services=services,
                database_path=workspace / "victim.sqlite3",
                artifact_dir=workspace / "artifacts",
                log_dir=workspace / "logs",
                local_only=True,
                trusted_proxy=False,
            )
            token = uuid.uuid4().hex
            victim = victim_app(
                settings=settings,
                test_config={
                    "DEFENSE_PROFILE": profile,
                    "TEST_API_TOKEN": token,
                    "SECRET_KEY": uuid.uuid4().hex,
                },
            )
            with victim.app_context():
                db.create_all()
                seed_lab_data()
            apps = {
                "victim": victim,
                "attacker": attacker_app(settings=settings),
                "partner": partner_app(settings=settings),
            }
            for name, app in apps.items():
                reservations[name].close()
                server = make_server("127.0.0.1", services[name].port, app, threaded=True)
                servers.append(server)
                thread = threading.Thread(
                    target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                )
                threads.append(thread)
                thread.start()
            reservations["auditor"].close()
            yield {
                "settings": settings,
                "token": token,
                "origins": {name: item.public_origin for name, item in services.items()},
                "actual_defense": json.loads(json.dumps(victim.config["DEFENSE"].as_dict())),
                "partner_embed_origins": list(victim.config["PARTNER_EMBED_ORIGINS"]),
            }
        finally:
            for server in reversed(servers):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=3)
            for sock in reservations.values():
                sock.close()
            if victim is not None:
                with victim.app_context():
                    db.session.remove()
                    db.engine.dispose()


def _state(origin: str, token: str) -> dict[str, Any]:
    response = local_get(
        f"{origin}/api/test/state/alice", headers={"X-Websec-Test-Token": token}, timeout=5
    )
    response.raise_for_status()
    payload = response.json()
    return {
        "balance_cents": payload["account"]["balance_cents"],
        "transfers": payload["transfers"],
        "grants": payload["grants"],
    }


def _valid_verification(dynamic: dict, framing: str | None, diagnosis: dict) -> bool:
    """A missed or unobserved click cannot establish that a defense worked."""
    if dynamic.get("errors"):
        return False
    click = dynamic.get("clickjacking") or {}
    if click.get("sensitive_action_triggered") is True:
        return (
            diagnosis.get("cause")
            in {"business_triggered", "control_business_completed", "boundary_business_completed"}
            and diagnosis.get("confidence") == "observed"
        )
    if framing == "blocked":
        return True
    if diagnosis.get("cause") in {"confirmation_required", "reauthentication_required"}:
        return diagnosis.get("confidence") == "observed"
    steps = click.get("steps") or []
    return bool(
        click.get("clicked") is True
        and steps
        and click.get("state_before") is not None
        and click.get("state_after") is not None
        and all(
            isinstance(step, dict)
            and step.get("clicked") is True
            and step.get("aligned") is True
            and step.get("hit_match") is True
            and isinstance(step.get("observed_target"), dict)
            and step["observed_target"].get("trusted") is True
            for step in steps
        )
    )


def _cursor_interaction_observation(evidence: dict) -> bool | None:
    """Derive the interaction result from native evidence, never its summary flag."""
    from websec_lab.auditor.scenario_analysis import cursor_misdirection_verified

    if cursor_misdirection_verified(evidence):
        return True

    def mapping(value):
        return value if isinstance(value, dict) else {}

    def numeric(value):
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        )

    measurements = mapping(evidence.get("measurements"))
    native = mapping(measurements.get("native_observed"))
    point = mapping(measurements.get("real_pointer"))
    fake = mapping(measurements.get("fake_pointer"))
    decoy = mapping(measurements.get("decoy_rect"))
    coordinates_present = all(
        numeric(point.get(key)) and numeric(fake.get(key)) for key in ("x", "y")
    ) and all(numeric(decoy.get(key)) for key in ("x", "y", "width", "height"))
    control_observed = any(
        isinstance(control, dict)
        and mapping(control.get("native_observed")).get("trusted") is True
        and mapping(control.get("native_observed")).get("selector") == "#cursor-decoy"
        for control in evidence.get("controls") or []
    )
    if (
        evidence.get("executed") is True
        and coordinates_present
        and isinstance(measurements.get("cursor_hidden"), bool)
        and native.get("trusted") is True
        and native.get("selector") == "#cursor-decoy"
        and decoy["x"] <= point["x"] <= decoy["x"] + decoy["width"]
        and decoy["y"] <= point["y"] <= decoy["y"] + decoy["height"]
        and decoy["x"] <= fake["x"] <= decoy["x"] + decoy["width"]
        and decoy["y"] <= fake["y"] <= decoy["y"] + decoy["height"]
        and control_observed
    ):
        return False
    return None


def _run_control(case: dict, lab: dict, marker: str, output: Path, trace: bool) -> CombinedReport:
    """Complete a clearly-labelled ordinary payment, with no transparent decoy."""
    origins, token = lab["origins"], lab["token"]
    target = f"{origins['victim']}/lab/quick-transfer?lab_run={marker}"
    legal = case["kind"] == "legit"
    view_url = f"{origins['partner']}/payment?lab_run={marker}" if legal else target
    report = CombinedReport(run_id=uuid.uuid4().hex[:12], target_url=target)
    dynamic = DynamicAuditResult(run_id=report.run_id, target_url=target, evidence_dir=str(output))
    before = _state(origins["victim"], token)
    clicked = False
    frame_verdict = "unknown"
    with BrowserSession(
        channel=case["browser"], viewport_profile=case["viewport"], trace_enabled=trace
    ) as session:
        page = session.page
        page.set_default_timeout(8_000)
        collector = EvidenceCollector(page, output)
        collector.timeline = dynamic.timeline
        collector.phase = "login"
        collector.record("control_started", "开始正常支付对照", {"kind": case["kind"]})
        _perform_login(page, LoginConfig(origins["victim"], "alice", "alice-lab"), 8_000)
        dynamic.login = LoginResult(
            performed=True, username="alice", success=True, final_url=page.url
        )
        dynamic.session_status = "logged_in"
        collector.phase = "click"
        page.goto(view_url, wait_until="load")
        page.wait_for_timeout(300)
        before_shot = collector.screenshot("clickjacking_before")
        collector.record(
            "control_before", "正常操作前页面", {"url": page.url}, screenshot=before_shot
        )
        steps = []
        frame = (
            next(
                (
                    frame
                    for frame in page.frames
                    if frame is not page.main_frame and "/lab/" in frame.url
                ),
                None,
            )
            if legal
            else page
        )
        if frame is not None:
            frame_verdict = "allowed"
            advance = frame.get_by_role("link", name="进入确认", exact=True)
            if advance.count():
                advance.click()
                # Iframe navigation can finish after click() returns. Observe
                # the actual confirmation page before looking for its submit.
                frame.locator(
                    '[data-quick-page="transfer"][data-stage="confirm"] #submit'
                ).wait_for(state="visible")
                collector.record("control_confirmation", "正常用户进入确认页面", {"url": frame.url})
            submit = frame.locator("#submit")
            if submit.count() and submit.is_visible() and submit.is_enabled():
                step_url = frame.url
                collector.active_step = 1
                submit.click()
                clicked = True
                page.wait_for_timeout(400)
                collector.active_step = None
                observed = (
                    collector.click_observations[-1] if collector.click_observations else None
                )
                steps.append(
                    {
                        "index": 1,
                        "target_url": target,
                        "frame_url": step_url,
                        "clicked": True,
                        "aligned": None,
                        "method": "explicit_locator_click",
                        "coordinates": observed.get("coordinates") if observed else None,
                        "coordinate_system": (
                            observed.get("coordinate_system") if observed else None
                        ),
                        "observed_target": observed,
                        "hit_match": observed.get("selector") == "#submit" if observed else None,
                        "timestamp": observed.get("timestamp") if observed else None,
                    }
                )
        blocked_by = framing_block_markers([entry.text for entry in collector.console])
        if legal and not clicked and blocked_by:
            frame_verdict = "blocked"
        after_shot = collector.screenshot("clickjacking_after")
        collector.record(
            "control_after", "正常操作后页面", {"url": page.url}, screenshot=after_shot
        )
        after = _state(origins["victim"], token)
        delta = _business_delta(before, after, marker)
        dynamic.clickjacking = ClickjackingResult(
            clicked=clicked,
            iframe_reloaded=clicked,
            sensitive_action_triggered=delta.attributed_changed,
            state_before=before,
            state_after=after,
            business_delta=delta,
            screenshot_before=before_shot,
            screenshot_after=after_shot,
            steps=steps,
            note=(
                "legitimate explicit payment; no misleading overlay"
                if legal
                else "ordinary top-level explicit payment"
            ),
        )
        dynamic.browser = {
            **session.resolved.describe(),
            "channel": case["browser"],
            "version": session.version,
        }
        dynamic.viewport = session.viewport_description()
        dynamic.final_url = frame.url if frame is not None else view_url
        if legal:
            dynamic.framing = FrameCheckResult(
                ancestor=origins["partner"], verdict=frame_verdict, blocked_by=blocked_by
            )
        collector.record(
            "business_verified",
            "核对正常业务记录",
            {
                "completed": delta.attributed_changed,
                "audit_run_id": marker,
                "balance_before_cents": before["balance_cents"],
                "balance_after_cents": after["balance_cents"],
            },
        )
        collector.dump_logs()
        if trace:
            try:
                session.stop_tracing(output / "trace.zip")
                if (output / "trace.zip").is_file():
                    dynamic.trace_path = str(output / "trace.zip")
            except Exception as exc:
                dynamic.warnings.append(f"正常业务 Trace 保存未完成：{type(exc).__name__}")
        report.dynamic = dynamic.as_dict()
        report.overall = {
            "verdict": "control_pass" if delta.attributed_changed else "control_failed",
            "label": (
                ("合法合作方支付已完成" if legal else "正常直接支付已完成")
                if delta.attributed_changed
                else "本次正常业务未完成"
            ),
            "clickjacking_triggered": None,
            "session_status": dynamic.session_status,
            "scope": "隔离数据库中的明确正常支付对照，不属于攻击成功案例。",
        }
        report.consistency = {
            "dynamic_framing": frame_verdict if legal else None,
            "static_framing": None,
            "agree": None,
            "note": "合法来源实际业务操作对照" if legal else "顶层正常业务操作对照",
        }
        report.run_conditions = {
            "kind": case["kind"],
            "scenario": case["scenario"],
            "account": "alice",
            "target_url": target,
            "final_url": dynamic.final_url,
            "requested_ancestor": origins["partner"] if legal else None,
            "actual_probe_origin": origins["partner"] if legal else None,
            "source_matches_request": True if legal else None,
            "browser": dynamic.browser,
            "viewport": dynamic.viewport,
            "defense_before": case["profile"],
            "defense_after": case["profile"],
        }
        report.evidence = {
            name: str(output / name)
            for name in (
                "clickjacking_before.png",
                "clickjacking_after.png",
                "network_log.json",
                "key_documents.json",
                "console_log.json",
            )
        }
    return report


def execute_case(
    case: dict,
    base: LabSettings,
    directory: Path,
    trace: bool = False,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute once; state-changing browser actions are never retried."""
    directory.mkdir(parents=True, exist_ok=True)
    evidence = directory / "evidence"
    evidence.mkdir(exist_ok=True)
    started = time.monotonic()
    row = {
        **case,
        "assessment_scope": (
            "framing"
            if case.get("kind") == "attack" and case.get("scenario") == "probe"
            else (
                "interaction"
                if case.get("kind") == "attack" and case.get("scenario") == "cursor"
                else "business"
            )
        ),
        "started_at": _now(),
        "ok": False,
        "status": "error",
        "errors": [],
        "static_framing": None,
        "dynamic_framing": None,
        "session_status": None,
        "attack_triggered": None,
        "business_triggered": None,
        "legitimate_business_triggered": None,
        "normal_business_triggered": None,
        "report_ready": False,
    }
    try:
        from websec_lab.auditor.benchmarks import reference_for_case

        if (
            case.get("kind") == "attack"
            and case.get("scenario") in {"cursor", "window"}
            and (case.get("source", "attacker") != "attacker" or case["viewport"] != "desktop")
        ):
            raise ValueError("光标与双窗口场景要求攻击者来源和桌面视口")
        if case.get("scenario") == "tap" and case["viewport"] != "mobile":
            raise ValueError("触摸劫持场景要求移动视口")
        row["profile_definition"] = json.loads(
            json.dumps(load_defense_settings().profile(case["profile"]).as_dict())
        )
        reference = reference_for_case(case)
        if reference is not None:
            row["reference"] = reference
        with isolated_lab(base, case["profile"]) as lab:
            origins = lab["origins"]
            row["actual_defense"] = lab["actual_defense"]
            row["partner_embed_origins"] = lab["partner_embed_origins"]
            row["origins"] = origins
            marker = uuid.uuid4().hex
            if case["kind"] == "attack":
                source = case.get("source", "attacker")
                probe_origin = origins["victim" if source == "same-origin" else source]
                row.update(
                    source_role="attacker" if source == "attacker" else "boundary",
                    actual_origin=probe_origin,
                    expected_source_origin=probe_origin,
                )
                kwargs = {
                    "target_url": f"{origins['victim']}/lab/quick-transfer?lab_run={marker}",
                    "ancestors": [probe_origin],
                    "click": case["scenario"] != "probe",
                    "login": LoginConfig(origins["victim"], "alice", "alice-lab"),
                    "state_check": StateCheckConfig(origins["victim"], "alice", lab["token"]),
                    "browser_channel": case["browser"],
                    "viewport_profile": case["viewport"],
                    "evidence_root": evidence,
                    "probe_origin": probe_origin,
                    "scenario": case["scenario"],
                    "collect_signals": False,
                    "poll_timeout_s": 3,
                    "progress": progress,
                }
                if trace:
                    kwargs["trace"] = True
                report = run_combined_audit(**kwargs)
                report.run_conditions.update(
                    kind="attack",
                    scenario=case["scenario"],
                    source=source,
                    source_role=row["source_role"],
                )
                if (
                    row["source_role"] == "boundary"
                    and row["assessment_scope"] == "business"
                    and not (report.dynamic or {}).get("errors")
                ):
                    triggered = ((report.dynamic or {}).get("clickjacking") or {}).get(
                        "sensitive_action_triggered"
                    )
                    report.overall.update(
                        verdict="boundary_observed",
                        label=(
                            "来源边界对照：操作已触发"
                            if triggered is True
                            else (
                                "来源边界对照：嵌入被阻断"
                                if report.consistency.get("dynamic_framing") == "blocked"
                                else "来源边界对照：本次未确认业务触发"
                            )
                        ),
                        scope="同源或合作方来源的条件对照；是否符合业务要求需结合来源白名单解释。",
                    )
            else:
                row.update(
                    source_role=case["kind"],
                    actual_origin=(
                        origins["partner"] if case["kind"] == "legit" else origins["victim"]
                    ),
                )
                if progress:
                    progress("control")
                report = _run_control(case, lab, marker, evidence, trace)
            dynamic = report.dynamic or {}
            row.update(
                run_id=report.run_id,
                errors=list(dynamic.get("errors") or []),
                static_framing=report.consistency.get("static_framing"),
                dynamic_framing=report.consistency.get("dynamic_framing"),
                session_status=dynamic.get("session_status"),
                verdict=report.overall.get("verdict"),
                diagnosis=report.as_dict().get("diagnosis"),
            )
            click = dynamic.get("clickjacking") or {}
            scene = dynamic.get("scenario_evidence") or click.get("scenario_evidence") or {}
            row["scenario_evidence"] = scene
            triggered = click.get("sensitive_action_triggered")
            classification_framing = (
                None if case["scenario"] == "window" else row["dynamic_framing"]
            )
            if row["assessment_scope"] == "framing":
                triggered = None
                valid = not row["errors"] and row["dynamic_framing"] in {"allowed", "blocked"}
            elif row["assessment_scope"] == "interaction":
                triggered = None
                row["interaction_hijacked"] = _cursor_interaction_observation(scene)
                from websec_lab.auditor.scenario_analysis import cursor_native_pointer_verified

                recorded = any(
                    isinstance(item, dict) and item.get("kind") == "native_pointer"
                    for item in scene.get("controls") or []
                )
                row["cursor_correction_verified"] = (
                    cursor_native_pointer_verified(scene) if recorded else None
                )
                valid = not row["errors"] and isinstance(row["interaction_hijacked"], bool)
            else:
                valid = _valid_verification(dynamic, classification_framing, row["diagnosis"] or {})
                if case["scenario"] == "window" and not row["errors"]:
                    measurements = scene.get("measurements") or {}
                    opener_isolated = (
                        scene.get("executed") is True
                        and (measurements.get("first_native_event") or {}).get("trusted") is True
                        and measurements.get("decoy_closed") is True
                        and measurements.get("target_handle_available") is False
                        and measurements.get("second_click_performed") is False
                    )
                    valid = bool(valid or opener_isolated)
                    row["window_opener_isolated"] = opener_isolated
            row["verification_valid"] = bool(valid)
            if case["kind"] == "attack" and triggered is False and not valid:
                triggered = None
            row["business_triggered"] = triggered
            if case["kind"] == "attack":
                row["attack_triggered"] = triggered
            else:
                row[
                    (
                        "legitimate_business_triggered"
                        if case["kind"] == "legit"
                        else "normal_business_triggered"
                    )
                ] = triggered
            row["ok"] = not row["errors"]
            row["status"] = (
                "error"
                if row["errors"]
                else (
                    "confirmed"
                    if triggered is True
                    else (
                        "blocked"
                        if classification_framing == "blocked"
                        else "not_triggered" if triggered is False else "unknown"
                    )
                )
            )
            if not row["errors"] and row["assessment_scope"] == "framing":
                row["status"] = {
                    "allowed": "framing_allowed",
                    "blocked": "framing_blocked",
                }.get(row["dynamic_framing"], "unknown")
            elif not row["errors"] and row["assessment_scope"] == "interaction":
                row["status"] = (
                    "interaction_hijacked"
                    if valid and row["interaction_hijacked"] is True
                    else "interaction_observed" if valid else "unknown"
                )
            pending = directory / ".report-pending"
            pending.mkdir()
            write_json_report(report, pending / "report.json")
            write_markdown_report(report, pending / "report.md")
            write_html_report(report, pending / "report.html")
            pending.rename(directory / "report")
            row["report_ready"] = True
    except Exception as exc:  # a failed case must not erase completed cases
        row.update(ok=False, status="error", errors=[f"{type(exc).__name__}: {exc}"[:700]])
    row.update(finished_at=_now(), duration_s=round(time.monotonic() - started, 3))
    return row


def summarize(rows: list[dict], expected_per_profile: int | None = None) -> dict[str, Any]:
    from websec_lab.auditor.evaluation import evaluate_cases

    summary = evaluate_cases(rows)
    recommendations = []
    for profile in dict.fromkeys(row["profile"] for row in rows):
        selected = [row for row in rows if row["profile"] == profile]
        attacks = [
            row
            for row in selected
            if row["kind"] == "attack"
            and row.get("source_role", "attacker") == "attacker"
            and row.get("assessment_scope", "business") == "business"
            and row.get("scenario") not in {"probe", "cursor"}
        ]
        boundary = [row for row in selected if row.get("source_role") == "boundary"]
        legit = [row for row in selected if row["kind"] == "legit"]
        normal = [row for row in selected if row["kind"] == "normal"]
        fully_observed = all(
            row.get("ok")
            and row.get("verification_valid")
            and isinstance(row.get("business_triggered"), bool)
            for row in attacks + legit + normal
        )
        complete = expected_per_profile is not None and len(selected) == expected_per_profile
        acceptable = bool(
            attacks
            and legit
            and normal
            and fully_observed
            and complete
            and all(row["business_triggered"] is False for row in attacks)
            and all(row["business_triggered"] is True for row in legit + normal)
        )
        recommendations.append(
            {
                "profile": profile,
                "satisfies_test_set": acceptable,
                "attack_cases": len(attacks),
                "legit_cases": len(legit),
                "normal_cases": len(normal),
                "fully_observed": fully_observed,
                "complete": complete,
                "boundary_cases": len(boundary),
                "non_business_cases": sum(
                    row.get("assessment_scope") in {"framing", "interaction"}
                    or row.get("scenario") in {"probe", "cursor"}
                    for row in selected
                ),
                "scope": "评估业务攻击与合法支付；嵌入探针、光标交互和来源边界对照单列。",
                "label": (
                    "满足当前攻击者来源与正常业务测试集" if acceptable else "未满足或证据尚不完整"
                ),
            }
        )
    summary["recommendations"] = recommendations
    return summary


class BatchManager:
    """One serial worker, atomic JSON persistence and cancellation at case boundaries."""

    def __init__(self, settings: LabSettings):
        self.settings = settings
        self.root = settings.artifact_dir / "batches"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._pending: deque[str] = deque()
        self._worker: threading.Thread | None = None
        for folder in self.root.iterdir():
            if not folder.is_dir() or not (folder / "batch.json").is_file():
                continue
            with suppress(OSError, ValueError):
                record = json.loads((folder / "batch.json").read_text(encoding="utf-8"))
                if not isinstance(record, dict) or record.get("batch_id") != folder.name:
                    continue
                if record.get("status") in {"queued", "running"}:
                    record.update(
                        status="interrupted",
                        finished_at=_now(),
                        error="服务重启，保留已完成案例；请重新提交剩余条件。",
                    )
                    self._save(record)

    def _save(self, record: dict) -> None:
        folder = self.root / record["batch_id"]
        folder.mkdir(exist_ok=True)
        temporary = folder / "batch.json.tmp"
        temporary.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(folder / "batch.json")

    def get(self, batch_id: str) -> dict | None:
        with self._lock:
            path = self.root / batch_id / "batch.json"
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                return (
                    value if isinstance(value, dict) and value.get("batch_id") == batch_id else None
                )
            except (OSError, ValueError):
                return None

    def recent(self, limit: int = 12) -> list[dict]:
        records = []
        with self._lock:
            for folder in self.root.iterdir():
                if folder.is_dir() and (record := self.get(folder.name)):
                    records.append(record)
        return sorted(records, key=lambda item: item.get("created_at", ""), reverse=True)[:limit]

    def submit(self, spec: BatchSpec) -> str:
        spec.validate()
        encoded = json.dumps(asdict(spec), sort_keys=True)
        with self._lock:
            for active in self.recent(limit=100):
                if (
                    active["status"] in {"queued", "running"}
                    and active.get("fingerprint") == encoded
                ):
                    return active["batch_id"]
            batch_id = uuid.uuid4().hex[:12]
            record = {
                "batch_id": batch_id,
                "status": "queued",
                "created_at": _now(),
                "spec": asdict(spec),
                "fingerprint": encoded,
                "total": spec.case_count,
                "completed": 0,
                "rows": [],
                "summary": summarize([]),
                "expected_per_profile": spec.case_count // len(spec.profiles),
                "cancel_requested": False,
                "current_case": None,
                "phase": "queued",
                "scope": "独立 HTTP 本地靶场，每例独立数据库；HTTPS/SameSite 使用专项实验。",
            }
            self._save(record)
            self._pending.append(batch_id)
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._drain, daemon=True)
                self._worker.start()
            return batch_id

    def cancel(self, batch_id: str) -> bool:
        with self._lock:
            record = self.get(batch_id)
            if not record or record["status"] in TERMINAL:
                return False
            record["cancel_requested"] = True
            if record["status"] == "queued":
                record.update(status="cancelled", finished_at=_now())
            self._save(record)
            return True

    def _phase(self, batch_id: str, phase: str) -> None:
        with self._lock:
            if record := self.get(batch_id):
                record["phase"] = phase
                self._save(record)

    def _drain(self) -> None:
        while True:
            with self._lock:
                if not self._pending:
                    self._worker = None
                    return
                batch_id = self._pending.popleft()
                record = self.get(batch_id)
                if not record or record["status"] != "queued":
                    continue
                record.update(status="running", started_at=_now())
                self._save(record)
            try:
                spec = BatchSpec(**record["spec"])
                for case in spec.cases():
                    with self._lock:
                        record = self.get(batch_id)
                        if record["cancel_requested"]:
                            break
                        record.update(current_case=case, phase="starting")
                        self._save(record)
                    row = execute_case(
                        case,
                        self.settings,
                        self.root / batch_id / case["case_id"],
                        trace=spec.trace,
                        progress=lambda phase, bid=batch_id: self._phase(bid, phase),
                    )
                    with self._lock:
                        record = self.get(batch_id)
                        record["rows"].append(row)
                        record.update(
                            completed=len(record["rows"]),
                            summary=summarize(record["rows"], record["expected_per_profile"]),
                        )
                        self._save(record)
                with self._lock:
                    record = self.get(batch_id)
                    failed = sum(not row["ok"] for row in record["rows"])
                    status = (
                        "cancelled"
                        if record["cancel_requested"]
                        else (
                            "done"
                            if not failed
                            else "failed" if failed == record["completed"] else "partial"
                        )
                    )
                    record.update(
                        status=status, finished_at=_now(), current_case=None, phase=status
                    )
                    self._save(record)
            except Exception as exc:
                with self._lock:
                    record = self.get(batch_id)
                    record.update(status="failed", finished_at=_now(), error=str(exc)[:700])
                    self._save(record)


_MANAGERS: dict[str, BatchManager] = {}
_MANAGER_LOCK = threading.Lock()


def get_manager(settings: LabSettings) -> BatchManager:
    key = str((settings.artifact_dir / "batches").resolve())
    with _MANAGER_LOCK:
        if key not in _MANAGERS:
            _MANAGERS[key] = BatchManager(settings)
        return _MANAGERS[key]


def export_csv(record: dict) -> str:
    keys = (
        "case_id",
        "kind",
        "profile",
        "scenario",
        "assessment_scope",
        "source",
        "source_role",
        "actual_origin",
        "browser",
        "viewport",
        "repeat",
        "status",
        "static_framing",
        "dynamic_framing",
        "session_status",
        "business_triggered",
        "interaction_hijacked",
        "cursor_correction_verified",
        "window_opener_isolated",
        "duration_s",
    )
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=keys, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(record["rows"])
    return "\ufeff" + stream.getvalue()


def export_markdown(record: dict) -> str:
    lines = [
        "# 批量点击劫持实验",
        "",
        f"- 批次：{record['batch_id']}",
        f"- 状态：{record['status']}；完成 {record['completed']}/{record['total']}",
        "- 每例使用独立 HTTP 靶场数据库，结果仅适用于所选条件。",
        "",
        "| 案例 | 类型 | 防御 | 场景 | 浏览器 | 视口 | 状态 | 业务触发 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in record["rows"]:
        values = [
            row.get(key)
            for key in (
                "case_id",
                "kind",
                "profile",
                "scenario",
                "browser",
                "viewport",
                "status",
                "business_triggered",
            )
        ]
        lines.append("| " + " | ".join(str(value).replace("|", "\\|") for value in values) + " |")
    lines.extend(["", "## 防御候选验证", ""])
    for candidate in record["summary"].get("recommendations", []):
        lines.append(f"- {candidate['profile']}：{candidate['label']}")
    return "\n".join(lines)
