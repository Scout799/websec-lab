"""Evidence collection for dynamic audits (T0706/T0707/T0708/T0711/T0712/T0715).

One collector attaches console / page-error / CSP-violation / network
listeners to the audit page, keeps bounded in-memory logs, writes every
screenshot into the run's evidence directory, and preserves the failure
scene (screenshot + HTML snapshot + console dump) when a step raises.
"""

from __future__ import annotations

import json
import time
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from playwright.sync_api import Page

CONSOLE_LOG_LIMIT = 400
NETWORK_LOG_LIMIT = 300
TIMELINE_LIMIT = 1000
SENSITIVE_KEYS = (
    "cookie",
    "authorization",
    "password",
    "token",
    "secret",
    "credential",
    "csrf",
    "api_key",
    "api-key",
    "apikey",
    "session_id",
    "sessionid",
)
CSP_MARKERS = (
    "Content Security Policy",
    "violates the following Content Security Policy",
    "ContentSecurityPolicy",
)


def evidence_url(value: str) -> str:
    """Keep URL context without exporting credentials or token query values."""
    try:
        parts = urlsplit(value)
        query = []
        for key, item in parse_qsl(parts.query, keep_blank_values=True):
            if any(word in key.casefold() for word in SENSITIVE_KEYS):
                item = "[redacted]"
            elif item.startswith(("http://", "https://")):
                item = evidence_url(item)
            query.append((key, item))
        return urlunsplit(
            (parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, urlencode(query), "")
        )
    except (TypeError, ValueError):
        return ""


def public_details(value):  # type: ignore[no-untyped-def]
    """Public timeline data never includes form values or authentication headers."""
    if isinstance(value, dict):
        return {
            key: (
                "[redacted]"
                if any(word in str(key).casefold() for word in SENSITIVE_KEYS)
                else public_details(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [public_details(item) for item in value]
    if isinstance(value, str) and value.startswith(("http://", "https://")):
        return evidence_url(value)
    return value


def timeline_event(
    timeline: list[dict[str, object]],
    phase: str,
    kind: str,
    title: str,
    details: dict[str, object] | None = None,
    *,
    screenshot: str | None = None,
    timestamp: str | None = None,
) -> dict[str, object] | None:
    if len(timeline) >= TIMELINE_LIMIT:
        return None
    event = {
        "id": f"event-{len(timeline) + 1:04d}",
        "phase": phase,
        "kind": kind,
        "timestamp": timestamp or datetime.now(UTC).isoformat(),
        "title": title,
        "details": public_details(details or {}),
    }
    if screenshot:
        event["screenshot"] = Path(screenshot).name
    timeline.append(event)
    return event


CLICK_OBSERVER_SCRIPT = """(() => {
    if (window.__websecAuditClickInstalled) return;
    window.__websecAuditClickInstalled = true;
    document.addEventListener('click', event => {
        const el = event.target instanceof Element ? event.target : null;
        if (!el || typeof window.__websecAuditClick !== 'function') return;
        const selector = el.id ? '#' + CSS.escape(el.id) : el.tagName.toLowerCase();
        const inputButton = el.tagName === 'INPUT' && ['submit', 'button'].includes(el.type);
        const text = inputButton ? el.value : (el.tagName === 'INPUT' ? '' : el.textContent);
        void window.__websecAuditClick({
            timestamp_ms: Date.now(), frame_url: location.href,
            selector: selector.slice(0, 200), tag: el.tagName.toLowerCase(),
            text: (text || '').trim().slice(0, 120), type: el.getAttribute('type'),
            trusted: event.isTrusted, button: event.button,
            pointer_type: event.pointerType || null, event_type: event.type,
            coordinates: {x: event.clientX, y: event.clientY},
            coordinate_system: 'frame-client-css-px'
        }).catch(() => {});
    }, true);
    document.addEventListener('touchstart', event => {
        const el = event.target instanceof Element ? event.target : null;
        const touch = event.changedTouches[0];
        if (!el || !touch || typeof window.__websecAuditClick !== 'function') return;
        void window.__websecAuditClick({
            timestamp_ms:Date.now(),frame_url:location.href,
            selector:el.id ? '#' + CSS.escape(el.id) : el.tagName.toLowerCase(),
            tag:el.tagName.toLowerCase(),type:el.getAttribute('type'),
            trusted:event.isTrusted,pointer_type:'touch',event_type:'touchstart',
            coordinates:{x:touch.clientX,y:touch.clientY},
            coordinate_system:'frame-client-css-px'
        }).catch(() => {});
    }, {capture:true,passive:true});
})();"""


@dataclass(slots=True)
class ConsoleEntry:
    timestamp: float
    type: str
    text: str

    def as_dict(self) -> dict[str, object]:
        return {"timestamp": self.timestamp, "type": self.type, "text": self.text}


@dataclass(slots=True)
class NetworkEntry:
    timestamp: float
    method: str
    url: str
    status: int | None
    resource_type: str
    phase: str = "unknown"

    def as_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "resource_type": self.resource_type,
            "phase": self.phase,
        }


@dataclass(slots=True)
class EvidenceCollector:
    """Bounded listeners plus evidence files under one run directory."""

    page: Page
    evidence_dir: Path
    console: list[ConsoleEntry] = field(default_factory=list)
    network: list[NetworkEntry] = field(default_factory=list)
    network_truncated: bool = False
    csp_violations: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    documents: list[dict[str, object]] = field(default_factory=list)
    phase: str = "startup"
    timeline: list[dict[str, object]] = field(default_factory=list)
    click_observations: list[dict[str, object]] = field(default_factory=list)
    active_step: int | None = None
    interaction_recording_error: str | None = None
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        # Playwright's sync API caches handler wrappers as attributes on the
        # callable, so hand it plain closures instead of bound methods of a
        # slots dataclass.
        self.page.on("console", lambda message: self._on_console(message))
        self.page.on("pageerror", lambda error: self._on_page_error(error))
        self.page.on("response", lambda response: self._on_response(response))
        try:
            self.page.expose_binding(
                "__websecAuditClick", lambda source, payload: self._on_native_click(payload, source)
            )
            self.page.add_init_script(CLICK_OBSERVER_SCRIPT)
        except Exception as exc:
            self.interaction_recording_error = type(exc).__name__

    # ---- listeners -------------------------------------------------------

    def record(
        self,
        kind: str,
        title: str,
        details: dict[str, object] | None = None,
        *,
        screenshot: str | None = None,
    ) -> dict[str, object] | None:
        return timeline_event(
            self.timeline, self.phase, kind, title, details, screenshot=screenshot
        )

    def _on_native_click(self, payload, source=None) -> None:  # type: ignore[no-untyped-def]
        if self.phase != "click" or self.active_step is None or len(self.click_observations) >= 100:
            return
        if not isinstance(payload, dict):
            return
        if isinstance(source, dict):
            actual_url = getattr(source.get("frame"), "url", None)
            if isinstance(actual_url, str):
                payload = {**payload, "callback_frame_url": actual_url}
        safe = public_details(
            {
                key: payload[key]
                for key in (
                    "frame_url",
                    "callback_frame_url",
                    "selector",
                    "tag",
                    "text",
                    "type",
                    "trusted",
                    "button",
                    "pointer_type",
                    "event_type",
                    "coordinates",
                    "coordinate_system",
                )
                if key in payload
            }
        )
        safe["step_index"] = self.active_step
        try:
            timestamp = datetime.fromtimestamp(float(payload["timestamp_ms"]) / 1000, UTC)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            return
        safe["timestamp"] = timestamp.isoformat()
        self.click_observations.append(safe)
        timeline_event(
            self.timeline,
            self.phase,
            "native_input" if safe.get("event_type") == "touchstart" else "native_click",
            (
                "浏览器观察到原生触摸事件"
                if safe.get("event_type") == "touchstart"
                else "浏览器观察到实际点击事件"
            ),
            safe,
            timestamp=safe["timestamp"],
        )

    def _on_console(self, message) -> None:  # type: ignore[no-untyped-def]
        entry = ConsoleEntry(timestamp=time.time(), type=message.type, text=message.text[:500])
        if len(self.console) < CONSOLE_LOG_LIMIT:
            self.console.append(entry)
        if any(marker in message.text for marker in CSP_MARKERS):
            self.csp_violations.append(message.text[:500])

    def _on_page_error(self, error: Exception) -> None:
        self.page_errors.append(str(error)[:500])

    def _on_response(self, response) -> None:  # type: ignore[no-untyped-def]
        request = response.request
        try:
            resource_type = request.resource_type
        except Exception:  # pragma: no cover - defensive against closed requests
            resource_type = "unknown"

        # Round-2 §4: document responses are key framing evidence and are
        # ALWAYS captured, even after the ordinary network log hits its cap.
        if resource_type == "document":
            headers: dict[str, list[str]] = {}
            for item in response.headers_array():
                name = item["name"].lower()
                value = item["value"]
                if name == "set-cookie":
                    pair, separator, attributes = value.partition(";")
                    cookie_name = pair.partition("=")[0]
                    value = f"{cookie_name}=[redacted]{separator}{attributes}"
                elif name in {"cookie", "authorization", "proxy-authorization"}:
                    value = "[redacted]"
                headers.setdefault(name, []).append(value)
            frame_url = None
            parent_frame_url = None
            with suppress(Exception):
                frame_url = response.frame.url
                parent = response.frame.parent_frame
                parent_frame_url = parent.url if parent is not None else None
            self.documents.append(
                {
                    "url": response.url,
                    "status": response.status,
                    "headers": headers,
                    "timestamp": time.time(),
                    "phase": self.phase,
                    "frame_url": frame_url,
                    "parent_frame_url": parent_frame_url,
                }
            )
            if self.phase in {"framing", "click"}:
                self.record(
                    "document_response",
                    "浏览器收到文档响应",
                    {
                        "url": response.url,
                        "method": request.method,
                        "status": response.status,
                        "frame_url": frame_url,
                        "parent_frame_url": parent_frame_url,
                        "headers": {
                            key: values
                            for key, values in headers.items()
                            if key
                            in {
                                "x-frame-options",
                                "content-security-policy",
                                "content-security-policy-report-only",
                                "content-type",
                                "location",
                            }
                        },
                    },
                )

        if len(self.network) >= NETWORK_LOG_LIMIT:
            self.network_truncated = True
            return
        self.network.append(
            NetworkEntry(
                timestamp=time.time(),
                method=request.method,
                url=response.url,
                status=response.status,
                resource_type=resource_type,
                phase=self.phase,
            )
        )

    # ---- evidence writers --------------------------------------------------

    def screenshot(self, name: str) -> str:
        path = self.evidence_dir / f"{name}.png"
        self.page.screenshot(path=str(path), full_page=True)
        self.files.append(path.name)
        return str(path)

    def snapshot_html(self, name: str = "failure_page") -> str:
        path = self.evidence_dir / f"{name}.html"
        path.write_text(self.page.content(), encoding="utf-8")
        self.files.append(path.name)
        return str(path)

    def dump_logs(self) -> None:
        console_path = self.evidence_dir / "console_log.json"
        console_path.write_text(
            json.dumps([entry.as_dict() for entry in self.console], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        network_path = self.evidence_dir / "network_log.json"
        network_payload = {
            "truncated": self.network_truncated,
            "truncation_note": (
                f"普通资源日志达到上限 {NETWORK_LOG_LIMIT} 后截断；"
                "document 类型的关键响应始终完整保留在 key_documents.json"
                if self.network_truncated
                else ""
            ),
            "entries": [entry.as_dict() for entry in self.network],
        }
        network_path.write_text(
            json.dumps(network_payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        # Round-2 §4: key document evidence (URL + status + framing headers,
        # Cookie VALUES stripped) survives independently of the ordinary log.
        key_documents = [
            {
                "url": item["url"],
                "status": item["status"],
                "timestamp": item.get("timestamp"),
                "phase": item.get("phase"),
                "frame_url": item.get("frame_url"),
                "parent_frame_url": item.get("parent_frame_url"),
                "headers": {
                    name: values
                    for name, values in item["headers"].items()
                    if name.lower() not in {"set-cookie", "cookie"}
                },
                "set_cookie_present": any(
                    name.lower() in {"set-cookie", "cookie"} for name in item["headers"]
                ),
            }
            for item in self.documents
        ]
        key_path = self.evidence_dir / "key_documents.json"
        key_path.write_text(
            json.dumps(
                {
                    "count": len(key_documents),
                    "cookie_values_redacted": True,
                    "documents": key_documents,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.files.extend([console_path.name, network_path.name, key_path.name])
        timeline_path = self.evidence_dir / "timeline.json"
        timeline_path.write_text(
            json.dumps({"events": self.timeline}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        self.files.append(timeline_path.name)

    def save_storage_state(self, name: str = "storage_state.json") -> str:
        path = self.evidence_dir / name
        self.page.context.storage_state(path=str(path))
        self.files.append(path.name)
        return str(path)

    # ---- failure-scene preservation (T0715) --------------------------------

    def preserve_failure(self, step: str, error: Exception) -> str:
        """Capture screenshot + HTML + a dedicated console dump for a failed step."""

        prefix = f"failure_{step}"
        shot = self.evidence_dir / f"{prefix}.png"
        try:
            self.page.screenshot(path=str(shot), full_page=True)
            self.files.append(shot.name)
        except Exception:  # pragma: no cover - page may already be gone
            shot = None  # type: ignore[assignment]
        try:
            html_path = self.evidence_dir / f"{prefix}.html"
            html_path.write_text(self.page.content(), encoding="utf-8")
            self.files.append(html_path.name)
        except Exception:  # pragma: no cover
            pass
        report = self.evidence_dir / f"{prefix}_report.json"
        report.write_text(
            json.dumps(
                {
                    "step": step,
                    "error": repr(error),
                    "url": self.page.url,
                    "console_tail": [entry.as_dict() for entry in self.console[-30:]],
                    "page_errors": self.page_errors[-10:],
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.files.append(report.name)
        return str(report)


def framing_block_markers(console_texts: list[str]) -> list[str]:
    """Which mechanisms blocked framing, judging from console evidence.

    Report-Only policies log violations with CSP wording too ("...
    violates the following report-only Content Security Policy
    directive ...") even though nothing is blocked, so those messages
    must not count as blocking evidence.
    """

    enforcing_texts = [
        text
        for text in console_texts
        if "report-only" not in text.lower() and "report only" not in text.lower()
    ]
    blocked_by: list[str] = []
    if any(
        "x-frame-options" in text.lower()
        and ("refused" in text.lower() or "denied" in text.lower())
        for text in enforcing_texts
    ):
        blocked_by.append("xfo")
    if any(
        "frame-ancestors" in text.lower()
        and any(word in text.lower() for word in ("violat", "blocked", "refused"))
        for text in enforcing_texts
    ):
        blocked_by.append("csp")
    return blocked_by
