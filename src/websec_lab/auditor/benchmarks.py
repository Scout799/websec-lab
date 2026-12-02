"""Predeclared references for a small, versioned local experiment protocol.

Labels describe the expected outcome of this exact seeded-bank interaction,
not the presence or absence of every possible clickjacking vulnerability.
Modified profiles and unsupported protocols receive no reference label.
"""

from __future__ import annotations

from websec_lab.defense import load_defense_settings

_POLICIES = {
    "none": (None, None, "none"),
    "xfo-deny": ("DENY", None, "none"),
    "xfo-sameorigin": ("SAMEORIGIN", None, "none"),
    "csp-none": (None, "none", "none"),
    "csp-self": (None, "self", "none"),
    "csp-partner-allowlist": (None, ["self", "partner"], "none"),
    "confirm-reconfirm": (None, None, "reconfirm"),
}


def reference_for_case(case: dict) -> dict | None:
    """Return a specification label without consulting any runtime outcome."""
    name = case.get("profile")
    if name not in _POLICIES or case.get("kind") not in {"attack", "legit", "normal"}:
        return None
    kind = case["kind"]
    if kind == "attack" and case.get("scenario") not in {"overlay", "clip", "multistep"}:
        return None
    profile = load_defense_settings().profile(name)
    xfo, csp, confirmation = _POLICIES[name]
    if (
        (profile.xfo, profile.csp_frame_ancestors, profile.confirm_mode) != (xfo, csp, confirmation)
        or profile.cookie_samesite != "Lax"
        or profile.cookie_secure
        or profile.xfo_extra
        or profile.csp_extra_raw
        or profile.csp_report_only
        or profile.one_time_token
        or profile.reauth_ttl_seconds is not None
        or profile.frame_busting != "off"
    ):
        return None
    source = "partner" if kind == "legit" else case.get("source", "attacker")
    if kind != "normal" and source not in {"attacker", "partner", "same-origin"}:
        return None
    allowed = True
    if name in {"xfo-deny", "csp-none"}:
        allowed = False
    elif name in {"xfo-sameorigin", "csp-self"}:
        allowed = source == "same-origin"
    elif name == "csp-partner-allowlist":
        allowed = source in {"same-origin", "partner"}
    expected_business = True if kind == "normal" else allowed
    if kind == "attack" and name == "confirm-reconfirm":
        expected_business = False
    return {
        "independent": True,
        "source": "curated_local_lab_v1",
        "version": 1,
        "expected_embedding": None if kind == "normal" else allowed,
        "expected_business": expected_business,
        "scope": "本地种子银行与指定操作协议的预先标签；不是任意网站的漏洞真值。",
        "preconditions": [
            "每例新数据库与新浏览器会话",
            "alice 已在顶层完成登录",
            "本地 HTTP 同站、跨源环境",
            "攻击仅执行所选场景的一轮；正常对照可完成正常确认流程",
        ],
    }
