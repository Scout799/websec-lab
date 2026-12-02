"""Unified result data structures for dynamic audits (T0716).

Every dynamic audit produces one :class:`DynamicAuditResult` that serializes
to JSON; all evidence (screenshots, console log, network log, page snapshot)
is written into a per-run evidence directory and referenced by path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(slots=True)
class FrameCheckResult:
    """Verdict for embedding the target from one ancestor origin."""

    ancestor: str
    verdict: str  # "allowed" | "blocked" | "unknown"
    blocked_by: list[str] = field(default_factory=list)  # subset of {"xfo", "csp"}
    signals: dict[str, object] = field(default_factory=dict)
    screenshot: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "ancestor": self.ancestor,
            "verdict": self.verdict,
            "blocked_by": list(self.blocked_by),
            "signals": dict(self.signals),
            "screenshot": self.screenshot,
        }


@dataclass(slots=True)
class BusinessDelta:
    """Record-level business attribution for one verification window.

    Compares full records (not just counters) so unrelated concurrent
    activity can be told apart from changes caused by this audit.
    """

    balance_delta_cents: int | None = None
    new_transfers: list[dict[str, object]] = field(default_factory=list)
    new_grants: list[dict[str, object]] = field(default_factory=list)
    removed_grant_ids: list[int] = field(default_factory=list)
    changed: bool | None = None
    attributed_changed: bool | None = None
    attribution_basis: str = "unconfirmed"
    audit_run_id: str | None = None
    attributed_transfers: list[dict[str, object]] = field(default_factory=list)
    attributed_grants: list[dict[str, object]] = field(default_factory=list)
    unrelated_transfers: list[dict[str, object]] = field(default_factory=list)
    unrelated_grants: list[dict[str, object]] = field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "balance_delta_cents": self.balance_delta_cents,
            "new_transfers": list(self.new_transfers),
            "new_grants": list(self.new_grants),
            "removed_grant_ids": list(self.removed_grant_ids),
            "changed": self.changed,
            "attributed_changed": self.attributed_changed,
            "attribution_basis": self.attribution_basis,
            "audit_run_id": self.audit_run_id,
            "attributed_transfers": list(self.attributed_transfers),
            "attributed_grants": list(self.attributed_grants),
            "unrelated_transfers": list(self.unrelated_transfers),
            "unrelated_grants": list(self.unrelated_grants),
            "note": self.note,
        }


@dataclass(slots=True)
class ClickjackingResult:
    """Outcome of a coordinate click against the overlay harness."""

    clicked: bool
    iframe_reloaded: bool
    sensitive_action_triggered: bool | None
    state_before: dict[str, object] | None = None
    state_after: dict[str, object] | None = None
    business_delta: BusinessDelta | None = None
    screenshot_before: str | None = None
    screenshot_after: str | None = None
    note: str = ""
    steps: list[dict[str, object]] = field(default_factory=list)
    scenario_evidence: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "clicked": self.clicked,
            "iframe_reloaded": self.iframe_reloaded,
            "sensitive_action_triggered": self.sensitive_action_triggered,
            "state_before": self.state_before,
            "state_after": self.state_after,
            "business_delta": self.business_delta.as_dict() if self.business_delta else None,
            "screenshot_before": self.screenshot_before,
            "screenshot_after": self.screenshot_after,
            "note": self.note,
            "steps": list(self.steps),
            "scenario_evidence": dict(self.scenario_evidence),
        }


@dataclass(slots=True)
class LoginResult:
    performed: bool
    username: str | None = None
    storage_state: str | None = None
    final_url: str | None = None
    success: bool | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "performed": self.performed,
            "username": self.username,
            "storage_state": self.storage_state,
            "final_url": self.final_url,
            "success": self.success,
        }


@dataclass(slots=True)
class DynamicAuditResult:
    """Everything produced by one dynamic audit run."""

    run_id: str
    target_url: str
    final_url: str | None = None
    final_url_stage: str | None = None
    probe_origin: str | None = None
    requested_probe_origin: str | None = None
    probe_origin_match: bool | None = None
    probe_unavailable_reason: str | None = None
    # Embed / session / business outcomes kept separate (round-1 plan §3).
    session_status: str = (
        "not_attempted"  # logged_in|login_failed|login_page_embedded|unconfirmed|not_attempted
    )
    session_evidence: dict[str, object] = field(default_factory=dict)
    defense_before: str | None = None
    defense_after: str | None = None
    defense_changed_during_run: bool | None = None
    started_at: str = field(default_factory=_utc_now_iso)
    finished_at: str | None = None
    browser: dict[str, object] = field(default_factory=dict)
    viewport: dict[str, object] = field(default_factory=dict)
    login: LoginResult = field(default_factory=lambda: LoginResult(performed=False))
    framing: FrameCheckResult | None = None
    clickjacking: ClickjackingResult | None = None
    # Interactive elements a hijacked click could land on, with their boxes.
    hijack_points: list[dict[str, object]] = field(default_factory=list)
    hijack_screenshot: str | None = None
    evidence_dir: str | None = None
    evidence_files: list[str] = field(default_factory=list)
    console_count: int = 0
    network_count: int = 0
    network_truncated: bool = False
    csp_violations: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    timeline: list[dict[str, object]] = field(default_factory=list)
    trace_path: str | None = None
    trace_public: bool = False
    trace_scope: str = "local_private"
    scenario: str = "overlay"
    scenario_evidence: dict[str, object] = field(default_factory=dict)

    @property
    def framing_blocked(self) -> bool | None:
        if self.framing is None:
            return None
        return self.framing.verdict == "blocked"

    def summary(self) -> dict[str, object]:
        return {
            "framing_verdict": self.framing.verdict if self.framing else None,
            "framing_blocked_by": self.framing.blocked_by if self.framing else [],
            "session_status": self.session_status,
            "clickjacking_triggered": (
                self.clickjacking.sensitive_action_triggered if self.clickjacking else None
            ),
            "run_ok": not self.errors,
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "target_url": self.target_url,
            "final_url": self.final_url,
            "final_url_stage": self.final_url_stage,
            "probe_origin": self.probe_origin,
            "requested_probe_origin": self.requested_probe_origin,
            "probe_origin_match": self.probe_origin_match,
            "probe_unavailable_reason": self.probe_unavailable_reason,
            "session_status": self.session_status,
            "session_evidence": dict(self.session_evidence),
            "defense_before": self.defense_before,
            "defense_after": self.defense_after,
            "defense_changed_during_run": self.defense_changed_during_run,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "browser": dict(self.browser),
            "viewport": dict(self.viewport),
            "login": self.login.as_dict(),
            "framing": self.framing.as_dict() if self.framing else None,
            "clickjacking": self.clickjacking.as_dict() if self.clickjacking else None,
            "hijack_points": list(self.hijack_points),
            "hijack_screenshot": self.hijack_screenshot,
            "evidence_dir": self.evidence_dir,
            "evidence_files": list(self.evidence_files),
            "console_count": self.console_count,
            "network_count": self.network_count,
            "network_truncated": self.network_truncated,
            "csp_violations": list(self.csp_violations),
            "page_errors": list(self.page_errors),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "timeline": list(self.timeline),
            "trace_path": self.trace_path,
            "trace_public": self.trace_public,
            "trace_scope": self.trace_scope,
            "scenario": self.scenario,
            "scenario_evidence": dict(self.scenario_evidence),
            "summary": self.summary(),
        }

    def to_json_file(self, path: Path) -> Path:
        path.write_text(json.dumps(self.as_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        return path
