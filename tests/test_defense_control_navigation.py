"""Deterministic regression for a legitimate iframe's delayed confirmation load."""

from types import SimpleNamespace

import pytest

from websec_lab.auditor import batch


@pytest.mark.parametrize("blocked", [False, True])
def test_control_waits_for_confirm_document_and_never_advances_blocked_frame(
    monkeypatch, tmp_path, blocked
):
    events = []
    observed_clicks = []
    origins = {
        name: f"http://127.0.0.1:{port}"
        for name, port in (
            ("victim", 31001),
            ("attacker", 31002),
            ("partner", 31003),
        )
    }

    class Locator:
        def __init__(self, frame, role):
            self.frame, self.role = frame, role

        def count(self):
            return int(self.role == "advance" or self.frame.loaded)

        def wait_for(self, *, state):
            assert state == "visible" and self.role == "confirmation"
            assert events == ["advance"]
            self.frame.loaded = True
            self.frame.url += "&stage=2"
            events.append("confirmation-loaded")

        def is_visible(self):
            return self.frame.loaded

        def is_enabled(self):
            return self.frame.loaded

        def click(self):
            if self.role == "advance":
                events.append("advance")
                # The old document remains active until the confirmation wait.
                assert self.frame.loaded is False
            else:
                assert events == ["advance", "confirmation-loaded"]
                events.append("submit")
                observed_clicks.append({"selector": "#submit", "trusted": True})

    class Frame:
        loaded = False
        url = origins["victim"] + "/lab/quick-transfer?lab_run=owned-marker"

        def get_by_role(self, *args, **kwargs):
            return Locator(self, "advance")

        def locator(self, selector):
            return Locator(self, "submit" if selector == "#submit" else "confirmation")

    frame = Frame()

    class Page:
        url = origins["partner"] + "/payment"
        main_frame = object()
        frames = [] if blocked else [frame]

        def set_default_timeout(self, timeout):
            pass

        def goto(self, url, **kwargs):
            self.url = url

        def wait_for_timeout(self, timeout):
            pass

    class Session:
        page = Page()
        resolved = SimpleNamespace(describe=lambda: {"engine": "chromium"})
        version = "unit-test"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def viewport_description(self):
            return {"profile": "desktop", "width": 1280, "height": 900}

    class Collector:
        console = (
            [SimpleNamespace(text="Refused to display in a frame because X-Frame-Options is deny")]
            if blocked
            else []
        )
        timeline = []
        click_observations = observed_clicks

        def __init__(self, *args):
            pass

        def screenshot(self, name):
            return str(tmp_path / (name + ".png"))

        def record(self, *args, **kwargs):
            pass

        def dump_logs(self):
            pass

    def state(*args):
        completed = "submit" in events
        return {
            "balance_cents": 100_000 - 123 * completed,
            "transfers": (
                [{"id": 1, "audit_run_id": "owned-marker", "amount_cents": 123}]
                if completed
                else []
            ),
            "grants": [],
        }

    monkeypatch.setattr(batch, "BrowserSession", lambda **kwargs: Session())
    monkeypatch.setattr(batch, "EvidenceCollector", Collector)
    monkeypatch.setattr(batch, "_perform_login", lambda *args: None)
    monkeypatch.setattr(batch, "_state", state)
    report = batch._run_control(
        {
            "kind": "legit",
            "profile": "confirm-reconfirm",
            "scenario": "partner-payment",
            "browser": "chrome",
            "viewport": "desktop",
        },
        {"origins": origins, "token": "unit-token"},
        "owned-marker",
        tmp_path,
        False,
    )
    click = report.dynamic["clickjacking"]
    assert click["clicked"] is not blocked
    assert click["sensitive_action_triggered"] is not blocked
    assert events == ([] if blocked else ["advance", "confirmation-loaded", "submit"])
    assert report.consistency["dynamic_framing"] == ("blocked" if blocked else "allowed")
