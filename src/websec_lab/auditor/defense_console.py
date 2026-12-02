"""Classroom defense controls and evidence from isolated comparison runs."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from flask import Blueprint, abort, current_app, render_template, request, send_file
from werkzeug.exceptions import HTTPException

from websec_lab.auditor.analyzer import analyze_response
from websec_lab.auditor.audit_console import _apply_defense, _test_token, _victim_origin
from websec_lab.auditor.batch import BatchSpec, browser_choices, get_manager
from websec_lab.auditor.dynamic.runner import shared_target_lock
from websec_lab.auditor.evidence import build_evidence_view
from websec_lab.auditor.headers import HeaderMap
from websec_lab.transport import local_get

defense_blueprint = Blueprint("defense_console", __name__)
_IDENTIFIER = re.compile(r"^[a-f0-9]{12}$")
_CASE = re.compile(r"^c[0-9]{4}$")
_HEADERS = ("X-Frame-Options", "Content-Security-Policy", "Cross-Origin-Opener-Policy")
_SHOTS = {
    "framing_probe.png": "浏览器嵌入结果",
    "clickjacking_before.png": "操作前画面",
    "clickjacking_after.png": "操作后画面",
    "hijack_points.png": "目标操作位置",
    "window_target_before.png": "目标窗口",
    "window_decoy_before.png": "诱导窗口",
}
DEFENSE_PROFILES = (
    {
        "name": "none",
        "label": "无防御",
        "layer": "对照基线",
        "scenario": "overlay",
        "description": "观察页面允许嵌入时的诱导点击和交易结果。",
    },
    {
        "name": "xfo-deny",
        "label": "禁止所有嵌入",
        "layer": "浏览器策略",
        "scenario": "overlay",
        "description": "用 X-Frame-Options: DENY 拒绝 iframe，并观察合作方是否受影响。",
    },
    {
        "name": "csp-partner-allowlist",
        "label": "允许合法合作方",
        "layer": "来源白名单",
        "scenario": "overlay",
        "description": "CSP 只允许目标服务自身和合作方，分别验证恶意嵌入与正常支付。",
    },
    {
        "name": "confirm-reconfirm",
        "label": "两步确认",
        "layer": "单次点击对照",
        "scenario": "overlay",
        "description": "增加详情与确认步骤，检查一次诱导点击是否直接产生转账。",
    },
    {
        "name": "coop-same-origin",
        "label": "隔离窗口联系",
        "layer": "窗口策略",
        "scenario": "window",
        "description": "用 COOP: same-origin 对照受控双窗口流程中的窗口联系和后续点击。",
    },
)
_PROFILES = {item["name"]: item for item in DEFENSE_PROFILES}


def _settings():
    return current_app.config["LAB_SETTINGS"]


def _origins() -> dict[str, str]:
    settings = _settings()
    return {
        "victim": _victim_origin(),
        "attacker": settings.service("attacker").public_origin.rstrip("/"),
        "partner": settings.service("partner").public_origin.rstrip("/"),
    }


def _error(message: str, status: int):
    return {"ok": False, "error": message}, status


def _profile_name() -> str:
    response = local_get(
        _origins()["victim"] + "/api/test/defense",
        headers={"X-Websec-Test-Token": _test_token()},
        timeout=4,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise RuntimeError(f"目标服务策略接口返回 HTTP {response.status_code}")
    payload = response.json()
    if not isinstance(payload, dict) or not isinstance(payload.get("profile"), str):
        raise RuntimeError("目标服务策略接口没有返回有效配置")
    return payload["profile"]


def _state() -> dict:
    before = _profile_name()
    origins = _origins()
    url = origins["victim"] + "/login"
    response = local_get(url, timeout=4, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError(f"目标服务页面返回 HTTP {response.status_code}")
    values = {}
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    for name in _HEADERS:
        repeated = raw_headers.getlist(name) if hasattr(raw_headers, "getlist") else []
        values[name] = repeated or ([response.headers[name]] if response.headers.get(name) else [])
    after = _profile_name()
    stable = before == after
    actual = HeaderMap(values)
    preview = []
    for role in ("attacker", "partner"):
        analysis = analyze_response(actual, (), url, [origins[role]])
        decision = analysis.decisions[0].as_dict()
        preview.append(
            {"role": role, **decision, "allowed": decision["allowed"] if stable else None}
        )
    return {
        "ok": True,
        "profile": after,
        "profile_label": _PROFILES.get(after, {}).get("label", after),
        "headers": {name: "\n".join(items) or None for name, items in values.items()},
        "final_url": str(getattr(response, "url", None) or url),
        "http_status": response.status_code,
        "snapshot_stable": stable,
        "observed_at": datetime.now(UTC).isoformat(),
        "origins": origins,
        "policy_preview": preview,
        "policy_preview_basis": "实际响应头推导的嵌入预期；浏览器结果见下方对照验证。",
    }


def _payload() -> dict:
    value = request.get_json(silent=True) if request.is_json else request.form.to_dict()
    if not isinstance(value, dict):
        raise ValueError("请提交防御配置")
    name = value.get("profile")
    if not isinstance(name, str) or name not in _PROFILES:
        raise ValueError("请选择页面中提供的防御方案")
    return value


def _manager():
    return get_manager(_settings())


def _record(batch_id: str) -> dict:
    if not _IDENTIFIER.fullmatch(batch_id):
        abort(404)
    record = _manager().get(batch_id)
    if record is None:
        abort(404)
    return record


def _case_root(batch_id: str, case_id: str, record: dict | None = None) -> Path:
    record = _record(batch_id) if record is None else record
    if not _CASE.fullmatch(case_id):
        abort(404)
    row = next((item for item in record.get("rows", []) if item.get("case_id") == case_id), None)
    if row is None or not row.get("report_ready"):
        abort(404)
    root = _manager().root.resolve()
    batch_root = (root / batch_id).resolve()
    folder = (batch_root / case_id).resolve()
    if not batch_root.is_relative_to(root) or not folder.is_relative_to(batch_root):
        abort(404)
    return folder


def _case_report(batch_id: str, case_id: str, record: dict | None = None) -> tuple[Path, dict]:
    folder = _case_root(batch_id, case_id, record)
    path = folder / "report/report.json"
    if not path.is_file() or not path.resolve().is_relative_to(folder):
        abort(404)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        abort(404)
    if not isinstance(value, dict):
        abort(404)
    return folder, value


def _image_path(folder: Path, report: dict, name: str) -> Path | None:
    evidence = report.get("evidence")
    value = evidence.get(name) if isinstance(evidence, dict) else None
    if name not in _SHOTS or not isinstance(value, str):
        return None
    path = Path(value).resolve()
    evidence_root = (folder / "evidence").resolve()
    if not evidence_root.is_relative_to(folder) or not path.is_relative_to(evidence_root):
        return None
    return path if path.is_file() else None


def _verification(record: dict) -> dict:
    value = {key: item for key, item in record.items() if key != "fingerprint"}
    batch_id = record["batch_id"]
    value["rows"] = []
    for saved in record.get("rows", []):
        row = dict(saved)
        row.update(report_url=None, screenshots=[], business_evidence=None, requests=[])
        if row.get("report_ready"):
            try:
                folder, report = _case_report(batch_id, row["case_id"], record)
                proof = build_evidence_view(report)
            except (HTTPException, OSError, ValueError, TypeError):
                row["evidence_error"] = "报告或证据文件暂时无法读取，请打开批次详情检查。"
                value["rows"].append(row)
                continue
            row["report_url"] = f"/audit/experiments/{batch_id}/case/{row['case_id']}"
            row["business_evidence"] = proof["business"]
            row["requests"] = proof["requests"]
            row["screenshots"] = [
                {
                    "name": name,
                    "label": label,
                    "url": f"/defense/verification/{batch_id}/evidence/{row['case_id']}/{name}",
                }
                for name, label in _SHOTS.items()
                if _image_path(folder, report, name) is not None
            ]
        value["rows"].append(row)
    spec = record.get("spec") or {}
    value.update(
        selected_profile=(spec.get("profiles") or [None])[-1],
        scenario=(spec.get("scenarios") or [None])[0],
        isolated=True,
        status_url=f"/defense/verification/{batch_id}",
        detail_url=f"/audit/experiments/{batch_id}",
    )
    return value


@defense_blueprint.get("/defense")
def defense_home():
    batch_id = request.args.get("batch", "")
    if batch_id and not _IDENTIFIER.fullmatch(batch_id):
        abort(404)
    return render_template(
        "auditor/defense_console.html",
        profiles=list(DEFENSE_PROFILES),
        browsers=browser_choices(),
        origins=_origins(),
        initial_profile="xfo-deny",
        initial_batch_id=batch_id,
    )


@defense_blueprint.get("/defense/state")
def defense_state():
    try:
        state = _state()
    except Exception as exc:
        return _error(f"暂时无法读取目标服务状态：{type(exc).__name__}", 503)
    response = current_app.json.response(state)
    response.headers["Cache-Control"] = "no-store"
    return response


@defense_blueprint.post("/defense/apply")
def defense_apply():
    try:
        profile = _payload()["profile"]
    except ValueError as exc:
        return _error(str(exc), 400)
    with shared_target_lock():
        problem = _apply_defense(profile)
        if problem:
            return _error(problem, 503)
        try:
            state = _state()
        except Exception as exc:
            return _error(f"已发送配置，暂时无法核对目标服务状态：{type(exc).__name__}", 503)
    if not state["snapshot_stable"] or state["profile"] != profile:
        state.update(ok=False, error="目标服务配置刚刚发生变化，请刷新当前状态后重试。")
        return state, 409
    return {**state, "applied": True}


@defense_blueprint.post("/defense/verify")
def defense_verify():
    try:
        payload = _payload()
        available = browser_choices()
        browser = payload.get("browser") or (available[0]["channel"] if available else None)
        if not isinstance(browser, str) or browser not in {item["channel"] for item in available}:
            raise ValueError("请选择已安装的浏览器")
        profile = payload["profile"]
        scenario = _PROFILES[profile]["scenario"]
        spec = BatchSpec(
            profiles=tuple(dict.fromkeys(("none", profile))),
            scenarios=(scenario,),
            browsers=(browser,),
            viewports=("desktop",),
            repeats=1,
            include_legit=True,
            include_normal=True,
            trace=False,
            sources=("attacker",),
        )
        identifier = _manager().submit(spec)
    except ValueError as exc:
        return _error(str(exc), 400)
    except Exception as exc:
        return _error(f"暂时无法启动对照验证：{type(exc).__name__}", 503)
    return {
        "ok": True,
        "batch_id": identifier,
        "status_url": f"/defense/verification/{identifier}",
        "detail_url": f"/audit/experiments/{identifier}",
        "total": spec.case_count,
        "selected_profile": profile,
        "scenario": scenario,
        "isolated": True,
    }, 202


@defense_blueprint.get("/defense/verification/<batch_id>")
def defense_verification(batch_id: str):
    response = current_app.json.response(_verification(_record(batch_id)))
    response.headers["Cache-Control"] = "no-store"
    return response


@defense_blueprint.get("/defense/verification/<batch_id>/evidence/<case_id>/<name>")
def defense_evidence(batch_id: str, case_id: str, name: str):
    if name not in _SHOTS:
        abort(404)
    folder, report = _case_report(batch_id, case_id)
    image = _image_path(folder, report, name)
    if image is None:
        abort(404)
    return send_file(image, mimetype="image/png")
