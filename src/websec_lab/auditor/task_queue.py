"""Background task queue for audit runs (round-2 §2).

The console's synchronous POST blocked for 10-30 s while the browser
worked. This module moves the run into a single-worker background thread
with a SQLite-backed state file so:

* the page gets a task id immediately and can poll progress,
* phases (validate → defense → login → framing → click → report) are
  visible while they run,
* a double-click cannot submit the same audit twice (dedup by active
  fingerprint),
* and a process restart marks stale "running" rows as interrupted.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PHASES = (
    "validate",
    "defense",
    "static",
    "login",
    "framing",
    "click",
    "hijack_points",
    "report",
    "done",
)
PHASE_LABELS = {
    "queued": "排队中",
    "validate": "检查输入",
    "defense": "切换防御",
    "static": "读取策略",
    "login": "登录目标账户",
    "framing": "检查嵌入",
    "click": "核对业务",
    "hijack_points": "定位候选控件",
    "report": "生成报告",
    "done": "完成",
    "failed": "失败",
    "interrupted": "中断",
    "partial": "部分完成",
}

TASK_ID_PATTERN = re.compile(r"^[0-9a-f]{10,32}$")


class _ConnCtx:
    """Open, commit-on-success, and ALWAYS close the connection."""

    def __init__(self, connect: Callable[[], sqlite3.Connection]) -> None:
        self._connect = connect
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> sqlite3.Connection:
        self._conn = self._connect()
        return self._conn

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._conn is not None:
            if exc_type is None:
                self._conn.commit()
            self._conn.close()
            self._conn = None


@dataclass(slots=True)
class TaskSubmission:
    """One validated audit request handed to the queue."""

    fingerprint: str  # dedup key: target|ancestor|account|defense|click
    target: str
    ancestor: str
    username: str
    password: str
    with_click: bool
    defense: str
    browsers: tuple[str, ...] = ("chrome",)
    viewport: str = "desktop"
    collect_signals: bool = False
    scenario: str = "overlay"
    trace: bool = False


class AuditTaskQueue:
    """Single-worker queue with a SQLite state file."""

    def __init__(self, state_path: Path) -> None:
        self._state_path = state_path
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._queue: list[tuple[str, TaskSubmission, Callable]] = []
        self._active_fingerprint: str | None = None
        self._init_db()
        self._recover_interrupted()

    # ---- persistence ------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._state_path, timeout=5)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with _ConnCtx(self._connect) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    phase TEXT NOT NULL DEFAULT 'queued',
                    fingerprint TEXT NOT NULL,
                    target TEXT NOT NULL,
                    ancestor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    defense TEXT NOT NULL,
                    with_click INTEGER NOT NULL DEFAULT 0,
                    run_id TEXT,
                    error TEXT,
                    started_at TEXT,
                    finished_at TEXT,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )""")
            columns = {row[1] for row in conn.execute("PRAGMA table_info(tasks)")}
            additions = {
                "browsers_json": "TEXT NOT NULL DEFAULT '[\"chrome\"]'",
                "viewport": "TEXT NOT NULL DEFAULT 'desktop'",
                "collect_signals": "INTEGER NOT NULL DEFAULT 0",
                "reports_json": "TEXT NOT NULL DEFAULT '[]'",
                "scenario": "TEXT NOT NULL DEFAULT 'overlay'",
                "trace": "INTEGER NOT NULL DEFAULT 0",
            }
            for name, declaration in additions.items():
                if name not in columns:
                    conn.execute(f"ALTER TABLE tasks ADD COLUMN {name} {declaration}")

    def _recover_interrupted(self) -> None:
        """A previous process may have died mid-run; mark those rows."""

        with _ConnCtx(self._connect) as conn:
            conn.execute(
                "UPDATE tasks SET status='interrupted',"
                " error='进程重启，运行中任务被标记为中断' WHERE status IN ('queued','running')"
            )

    # ---- public API ---------------------------------------------------------

    def submit(self, submission: TaskSubmission, executor: Callable) -> tuple[str, str]:
        """Queue a task; returns (task_id, status). Raises on duplicate."""

        with self._lock:
            active = self.get_active_by_fingerprint(submission.fingerprint)
            if active:
                raise DuplicateTaskError(active["task_id"])
            task_id = uuid.uuid4().hex[:12]
            # Persist the row BEFORE enqueueing (worker updates must win).
            self._insert(
                task_id,
                status="queued",
                phase="queued",
                fingerprint=submission.fingerprint,
                target=submission.target,
                ancestor=submission.ancestor,
                account=submission.username,
                defense=submission.defense,
                with_click=int(submission.with_click),
                browsers_json=json.dumps(submission.browsers),
                viewport=submission.viewport,
                collect_signals=int(submission.collect_signals),
                scenario=submission.scenario,
                trace=int(submission.trace),
            )
            self._queue.append((task_id, submission, executor))
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._drain, daemon=True, name="audit-task-worker"
                )
                self._worker.start()
        return task_id, "queued"

    def _drain(self) -> None:
        while True:
            with self._lock:
                if not self._queue:
                    self._worker = None
                    return
                task_id, submission, executor = self._queue.pop(0)
                self._active_fingerprint = submission.fingerprint
            try:
                # Upsert, not update: eliminates the submit-vs-worker race
                # where the worker's UPDATE preceded submit's INSERT.
                self._upsert(
                    task_id,
                    status="running",
                    phase="validate",
                    started_at=_now(),
                    fingerprint=submission.fingerprint,
                    target=submission.target,
                    ancestor=submission.ancestor,
                    account=submission.username,
                    defense=submission.defense,
                    with_click=int(submission.with_click),
                )
                executor(task_id, self)
                task = self.get_task(task_id)
                if task and task["status"] == "running":
                    self._update(task_id, status="done", phase="done", finished_at=_now())
            except Exception as exc:  # noqa: BLE001 - stored verbatim
                self._upsert(
                    task_id,
                    status="failed",
                    phase="failed",
                    error=str(exc)[:500],
                    finished_at=_now(),
                    fingerprint=submission.fingerprint,
                    target=submission.target,
                    ancestor=submission.ancestor,
                    account=submission.username,
                    defense=submission.defense,
                    with_click=int(submission.with_click),
                )
            finally:
                with self._lock:
                    self._active_fingerprint = None

    def set_phase(self, task_id: str, phase: str) -> None:
        if phase not in PHASES and phase != "failed":
            return
        self._update(task_id, phase=phase)

    def set_run_id(self, task_id: str, run_id: str) -> None:
        self._update(task_id, run_id=run_id)

    def set_reports(self, task_id: str, reports: list[dict[str, object]]) -> None:
        run_ids = [item["run_id"] for item in reports if item.get("run_id")]
        self._update(
            task_id,
            reports_json=json.dumps(reports, ensure_ascii=False),
            run_id=run_ids[0] if run_ids else None,
        )

    def finish(self, task_id: str, status: str, error: str | None = None) -> None:
        if status not in {"done", "partial", "failed"}:
            raise ValueError(f"Invalid terminal task status: {status}")
        self._update(
            task_id,
            status=status,
            phase="done" if status != "failed" else "failed",
            error=error,
            finished_at=_now(),
        )

    def get_task(self, task_id: str) -> dict[str, object] | None:
        with _ConnCtx(self._connect) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        return self._task_dict(row) if row else None

    def get_active_by_fingerprint(self, fingerprint: str) -> dict[str, object] | None:
        with _ConnCtx(self._connect) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM tasks WHERE fingerprint = ? AND status IN ('queued','running')"
                " ORDER BY created_at DESC LIMIT 1",
                (fingerprint,),
            ).fetchone()
        return self._task_dict(row) if row else None

    def list_recent(self, limit: int = 10) -> list[dict[str, object]]:
        with _ConnCtx(self._connect) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._task_dict(row) for row in rows]

    @staticmethod
    def _task_dict(row: sqlite3.Row) -> dict[str, object]:
        task = dict(row)
        task["browsers"] = json.loads(task.pop("browsers_json", '["chrome"]'))
        task["reports"] = json.loads(task.pop("reports_json", "[]"))
        task["collect_signals"] = bool(task.get("collect_signals", False))
        task["trace"] = bool(task.get("trace", False))
        return task

    def _update(self, task_id: str, **fields: object) -> None:
        """Update an existing task row; no-op when the row is absent."""

        if not fields:
            return
        set_clause = ", ".join(f"{key} = ?" for key in fields)
        values = [fields[key] for key in fields]
        with _ConnCtx(self._connect) as conn:
            conn.execute(
                f"UPDATE tasks SET {set_clause} WHERE task_id = ?",
                [*values, task_id],
            )

    def _upsert(self, task_id: str, **fields: object) -> None:
        # INSERT 用完整列（含 task_id）；ON CONFLICT 更新只用业务字段
        # （不含 task_id），因此绑定顺序是 values + business_values。
        business_keys = [key for key in fields]
        set_clause = ", ".join(f"{key} = ?" for key in business_keys)
        business_values = [fields[key] for key in business_keys]
        columns = ["task_id", *business_keys]
        insert_values = [task_id, *business_values]
        placeholders = ", ".join("?" for _ in insert_values)
        with _ConnCtx(self._connect) as conn:
            conn.execute(
                f"""INSERT INTO tasks ({", ".join(columns)}) VALUES ({placeholders})
                    ON CONFLICT(task_id) DO UPDATE SET {set_clause}""",
                [*insert_values, *business_values],
            )

    def _insert(self, task_id: str, **fields: object) -> None:
        columns = ["task_id", *fields]
        values = [task_id, *[fields[key] for key in fields]]
        placeholders = ", ".join("?" for _ in values)
        with _ConnCtx(self._connect) as conn:
            conn.execute(
                f"INSERT OR IGNORE INTO tasks ({', '.join(columns)}) VALUES ({placeholders})",
                values,
            )


class DuplicateTaskError(ValueError):
    """A task with the same fingerprint is already queued or running."""

    def __init__(self, active_task_id: str) -> None:
        super().__init__(f"相同条件的任务正在运行：{active_task_id}")
        self.active_task_id = active_task_id


def _now() -> str:
    import datetime as dt

    return dt.datetime.now(dt.UTC).isoformat()


# Module-level singleton accessor; the queue binds to one state file per app.
_queues: dict[str, AuditTaskQueue] = {}
_queues_lock = threading.Lock()


def get_queue(state_dir: Path) -> AuditTaskQueue:
    key = str(state_dir)
    with _queues_lock:
        if key not in _queues:
            _queues[key] = AuditTaskQueue(state_dir / "audit_tasks.sqlite3")
        return _queues[key]
