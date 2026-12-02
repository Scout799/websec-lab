"""Persistent specifications for isolated browser boundary experiments."""

from __future__ import annotations

import csv
import ctypes
import hashlib
import io
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from websec_lab.browser import discover_browsers
from websec_lab.config import LabSettings, repository_root

MAX_CASES = 48
JOB_PATTERN = re.compile(r"^[a-f0-9]{12}$")
CASE_PATTERN = re.compile(r"^[a-z0-9-]{1,120}$")
FRAMING_CASES = {
    "direct-parent-allowed": {
        "label": "直接父来源被允许",
        "expected": "allowed",
        "rule": "frame-ancestors 允许当前唯一祖先来源。",
    },
    "nested-outer-denied": {
        "label": "恶意外层祖先必须被拒绝",
        "expected": "blocked",
        "rule": "仅允许中间父来源，未允许外层祖先时嵌入必须被拒绝。",
    },
    "nested-all-allowed": {
        "label": "全部祖先均允许",
        "expected": "allowed",
        "rule": "外层及中间祖先均在 frame-ancestors 中。",
    },
    "report-only": {
        "label": "Report-Only 仅报告",
        "expected": "allowed",
        "rule": "仅 Report-Only frame-ancestors 不强制阻止嵌入。",
    },
    "meta-ignored": {
        "label": "meta 中 frame-ancestors 无效",
        "expected": "allowed",
        "rule": "通过 meta 声明的 frame-ancestors 指令被忽略。",
    },
    "default-src-no-fallback": {
        "label": "default-src 不替代 frame-ancestors",
        "expected": "allowed",
        "rule": "default-src 'none' 不自动产生 frame-ancestors 限制。",
    },
    "redirect-final-policy": {
        "label": "重定向最终响应拒绝嵌入",
        "expected": "blocked",
        "rule": "最终文档的强制 frame-ancestors 'none' 阻止嵌入。",
    },
}
COOKIE_PROFILES = {
    "strict": "https-samesite-strict",
    "lax": "https-samesite-lax",
    "none": "https-samesite-none",
}
EVIDENCE_NAMES = {
    "result.json",
    "network.json",
    "framing.png",
    "session.png",
    "before-click.png",
    "after-click.png",
}
_PROCESS_LOCK = threading.Lock()
_SUBMIT_LOCK = threading.Lock()
_PROCESSES: dict[str, subprocess.Popen] = {}


def now() -> str:
    return datetime.now(UTC).isoformat()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_name(path.name + ".tmp")
    pending.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    pending.replace(path)


def find_certificates() -> dict[str, Any]:
    root = repository_root()
    candidates = [root / ".websec-local/certs", root.parents[1] / ".websec-local/certs"]
    if os.getenv("WEBSEC_CERT_DIR"):
        candidates.insert(0, Path(os.environ["WEBSEC_CERT_DIR"]))
    for folder in candidates:
        files = {
            "ca": folder / "root-ca.crt",
            "certificate": folder / "lab.crt",
            "key": folder / "lab.key",
        }
        if all(path.is_file() for path in files.values()):
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(files["certificate"]), str(files["key"]))
                # File readiness does not imply browser trust. Each TLS case
                # verifies the actual certificate during browser navigation.
                return {
                    "ready": True,
                    "files": files,
                    "ca_sha256": hashlib.sha256(files["ca"].read_bytes()).hexdigest(),
                    "trust_verified": False,
                }
            except (OSError, ssl.SSLError):
                continue
    return {
        "ready": False,
        "files": {},
        "trust_verified": False,
        "reason": "未找到可用的本地实验 TLS 证书与私钥；不会跳过证书验证。",
    }


def preflight() -> dict[str, Any]:
    certificates = find_certificates()
    browsers = {}
    for browser in discover_browsers():
        if browser.channel in {"chrome", "msedge"}:
            browsers.setdefault(browser.channel, browser.as_dict())
    return {
        "browsers": list(browsers.values()),
        "framing_cases": FRAMING_CASES,
        "certificates_ready": certificates["ready"],
        "certificate_note": (
            "证书文件已就绪；信任状态以每次真实浏览器访问为准。"
            if certificates["ready"]
            else certificates["reason"]
        ),
        "setup_commands": [
            "python -m pip install -e .",
            "python -m websec_lab.https_lab setup --trust",
        ],
        "max_cases": MAX_CASES,
    }


def validate_spec(raw: dict[str, Any], *, check_environment: bool = True) -> dict[str, Any]:
    def choices(name: str, allowed: set[str], defaults: list[str]) -> list[str]:
        values = raw.get(name, defaults)
        if not isinstance(values, (list, tuple)) or not values:
            raise ValueError(f"{name} 至少选择一项。")
        if any(not isinstance(value, str) or value not in allowed for value in values):
            raise ValueError(f"{name} 包含不支持的选项。")
        return list(dict.fromkeys(values))

    suite = raw.get("suite", "framing")
    if suite not in {"framing", "cookies", "both"}:
        raise ValueError("不支持的边界实验类型。")
    browsers = choices("browsers", {"chrome", "msedge"}, ["chrome"])
    framing_cases = choices("framing_cases", set(FRAMING_CASES), list(FRAMING_CASES))
    profiles = choices("cookie_profiles", set(COOKIE_PROFILES), ["strict", "lax", "none"])
    relations = choices("relations", {"same-site", "cross-site"}, ["same-site", "cross-site"])
    policies = choices("cookie_policies", {"allow", "block"}, ["allow"])
    repeats = raw.get("repeats", 1)
    if isinstance(repeats, bool) or not isinstance(repeats, int) or not 1 <= repeats <= 3:
        raise ValueError("重复次数必须为 1–3。")
    cases = []
    for browser in browsers:
        for repeat in range(1, repeats + 1):
            if suite in {"framing", "both"}:
                for scenario in framing_cases:
                    cases.append(
                        {
                            "suite": "framing",
                            "scenario": scenario,
                            "browser": browser,
                            "repeat": repeat,
                            "case_id": f"framing-{scenario}-{browser}-{repeat}",
                        }
                    )
            if suite in {"cookies", "both"}:
                for profile in profiles:
                    for relation in relations:
                        for policy in policies:
                            cases.append(
                                {
                                    "suite": "cookies",
                                    "profile": profile,
                                    "relation": relation,
                                    "cookie_policy": policy,
                                    "browser": browser,
                                    "repeat": repeat,
                                    "case_id": (
                                        f"cookies-{profile}-{relation}-"
                                        f"{policy}-{browser}-{repeat}"
                                    ),
                                }
                            )
    if len(cases) > MAX_CASES:
        raise ValueError(f"本次组合共 {len(cases)} 例，上限为 {MAX_CASES}，请减少组合。")
    if check_environment:
        installed = {item.channel for item in discover_browsers()}
        if any(browser not in installed for browser in browsers):
            raise ValueError("所选浏览器未安装。")
        if suite in {"cookies", "both"}:
            certificates = find_certificates()
            if not certificates["ready"]:
                raise ValueError(certificates.get("reason", "本地实验 TLS 证书未就绪。"))
    return {
        "suite": suite,
        "browsers": browsers,
        "framing_cases": framing_cases,
        "cookie_profiles": profiles,
        "relations": relations,
        "cookie_policies": policies,
        "repeats": repeats,
        "cases": cases,
        "total": len(cases),
    }


def jobs_root(settings: LabSettings) -> Path:
    return settings.artifact_dir / "boundaries"


def job_dir(settings: LabSettings, job_id: str) -> Path:
    if not JOB_PATTERN.fullmatch(job_id):
        raise ValueError("Invalid boundary job id")
    return jobs_root(settings) / job_id


def _pid_alive(pid: int) -> bool | None:
    if os.name == "nt":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return False if ctypes.get_last_error() == 87 else None
        try:
            result = ctypes.c_ulong()
            return (
                result.value == 259
                if kernel.GetExitCodeProcess(handle, ctypes.byref(result))
                else None
            )
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        return None


def read_job(settings: LabSettings, job_id: str) -> dict[str, Any]:
    directory = job_dir(settings, job_id)
    state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    with _PROCESS_LOCK:
        process = _PROCESSES.get(str(directory))
    if process is not None and process.poll() is not None:
        with _PROCESS_LOCK:
            _PROCESSES.pop(str(directory), None)
        if state["status"] in {"queued", "running"}:
            state.update(
                status="failed",
                error="边界实验进程提前退出；请查看已保存的逐例结果。",
                finished_at=now(),
            )
            write_json(directory / "state.json", state)
    elif process is None and state["status"] in {"queued", "running"}:
        try:
            metadata = json.loads((directory / "process.json").read_text(encoding="utf-8"))
            pid = metadata.get("pid")
            if (
                isinstance(pid, int)
                and not isinstance(pid, bool)
                and pid > 0
                and _pid_alive(pid) is False
            ):
                state.update(
                    status="interrupted",
                    error="后台实验进程已退出，保留已完成证据，可重新提交。",
                    finished_at=now(),
                )
                write_json(directory / "state.json", state)
        except (OSError, ValueError):
            pass
    return state


def recent_jobs(settings: LabSettings) -> list[dict[str, Any]]:
    root = jobs_root(settings)
    if not root.is_dir():
        return []
    jobs = []
    for directory in sorted(root.iterdir(), key=lambda path: path.stat().st_mtime, reverse=True):
        if directory.is_dir() and JOB_PATTERN.fullmatch(directory.name):
            try:
                jobs.append(read_job(settings, directory.name))
            except (OSError, ValueError, KeyError):
                continue
        if len(jobs) == 12:
            break
    return jobs


def submit_job(settings: LabSettings, raw: dict[str, Any]) -> str:
    with _SUBMIT_LOCK:
        return _submit_job_locked(settings, raw)


def _submit_job_locked(settings: LabSettings, raw: dict[str, Any]) -> str:
    spec = validate_spec(raw)
    with _PROCESS_LOCK:
        if any(process.poll() is None for process in _PROCESSES.values()):
            raise ValueError("已有边界实验在运行，请等待完成或取消后再提交。")
    identifier = uuid.uuid4().hex[:12]
    directory = job_dir(settings, identifier)
    directory.mkdir(parents=True)
    write_json(directory / "spec.json", spec)
    state = {
        "job_id": identifier,
        "status": "queued",
        "created_at": now(),
        "updated_at": now(),
        "total": spec["total"],
        "completed": 0,
        "rows": [],
        "summary": {},
        "error": None,
        "suite": spec["suite"],
    }
    write_json(directory / "state.json", state)
    environment = dict(os.environ)
    environment["WEBSEC_PROJECT_ROOT"] = str(repository_root())
    source = str(repository_root() / "src")
    environment["PYTHONPATH"] = source + os.pathsep + environment.get("PYTHONPATH", "")
    command = [
        sys.executable,
        "-m",
        "websec_lab.auditor.boundary_worker",
        "--job-dir",
        str(directory),
        "--config",
        str(settings.source_path),
    ]
    try:
        with (directory / "worker.log").open("w", encoding="utf-8") as output:
            process = subprocess.Popen(
                command,
                cwd=str(repository_root()),
                env=environment,
                stdout=output,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        with _PROCESS_LOCK:
            _PROCESSES[str(directory)] = process
        write_json(directory / "process.json", {"pid": process.pid, "created_at": now()})
    except OSError as exc:
        state.update(
            status="failed", error=f"无法启动实验进程：{type(exc).__name__}", updated_at=now()
        )
        write_json(directory / "state.json", state)
    return identifier


def cancel_job(settings: LabSettings, job_id: str) -> None:
    directory = job_dir(settings, job_id)
    state = read_job(settings, job_id)
    if state["status"] in {"queued", "running"}:
        (directory / "cancel.flag").write_text("cancel requested", encoding="utf-8")


def csv_results(state: dict[str, Any]) -> str:
    output = io.StringIO(newline="")
    fields = (
        "case_id",
        "suite",
        "browser",
        "repeat",
        "expected",
        "observed",
        "status",
        "duration_s",
    )
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in state.get("rows", []):
        writer.writerow(
            {
                key: (
                    json.dumps(value, ensure_ascii=False)
                    if isinstance(value, (list, dict))
                    else value
                )
                for key, value in row.items()
            }
        )
    return output.getvalue()
