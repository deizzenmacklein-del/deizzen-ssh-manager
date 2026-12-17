"""Audit trail and operation records.

Every administrative action writes two things:

* an ``audit_events`` row, queryable from the application, and a JSON line in
  the audit log, so the trail survives even if the database is restored from an
  older backup;
* for account lifecycle work, an ``operations`` row that tracks the attempt from
  start to finish and records the failure reason.

Neither store ever receives a password or a key.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from .logsetup import get_audit_logger
from .timeutil import format_timestamp, parse_timestamp, utcnow


class OperationResult(str, Enum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class AuditEvent:
    occurred_at: datetime
    actor: str
    action: str
    target: str
    outcome: str
    environment: str = ""
    detail: str = ""


class AuditLog:
    """Writes administrative actions to the database and the audit log file."""

    def __init__(self, connection: sqlite3.Connection, environment: str = "") -> None:
        self._connection = connection
        self._environment = environment
        self._logger = get_audit_logger()

    def record(
        self,
        actor: str,
        action: str,
        target: str = "",
        outcome: str = "success",
        detail: str = "",
        when: datetime | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            occurred_at=when or utcnow(),
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            environment=self._environment,
            detail=detail,
        )
        self._connection.execute(
            "INSERT INTO audit_events "
            "(occurred_at, actor, action, target, outcome, environment, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                format_timestamp(event.occurred_at),
                event.actor,
                event.action,
                event.target,
                event.outcome,
                event.environment,
                event.detail,
            ),
        )
        self._logger.info(
            "%s %s %s %s",
            event.action,
            event.target,
            event.outcome,
            event.detail,
            extra={
                "context": {
                    "actor": event.actor,
                    "action": event.action,
                    "target": event.target,
                    "outcome": event.outcome,
                    "environment": event.environment,
                }
            },
        )
        return event

    def recent(self, limit: int = 20) -> list[AuditEvent]:
        rows = self._connection.execute(
            "SELECT occurred_at, actor, action, target, outcome, environment, detail "
            "FROM audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            AuditEvent(
                occurred_at=parse_timestamp(row["occurred_at"]) or datetime.min,
                actor=str(row["actor"]),
                action=str(row["action"]),
                target=str(row["target"]),
                outcome=str(row["outcome"]),
                environment=str(row["environment"]),
                detail=str(row["detail"]),
            )
            for row in rows
        ]


class OperationLog:
    """Tracks a single privileged attempt from start to finish."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def start(
        self,
        username: str,
        action: str,
        account_id: int | None = None,
        dry_run: bool = False,
        when: datetime | None = None,
    ) -> int:
        cursor = self._connection.execute(
            "INSERT INTO operations "
            "(account_id, username, action, started_at, result, dry_run, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, '')",
            (
                account_id,
                username,
                action,
                format_timestamp(when or utcnow()),
                OperationResult.RUNNING.value,
                1 if dry_run else 0,
            ),
        )
        return int(cursor.lastrowid or 0)

    def finish(
        self,
        operation_id: int,
        result: OperationResult,
        detail: str = "",
        when: datetime | None = None,
    ) -> None:
        self._connection.execute(
            "UPDATE operations SET result = ?, detail = ?, finished_at = ? WHERE id = ?",
            (
                result.value,
                detail,
                format_timestamp(when or utcnow()),
                operation_id,
            ),
        )

    def recent(self, limit: int = 20) -> list[dict[str, object]]:
        rows = self._connection.execute(
            "SELECT id, username, action, started_at, finished_at, result, dry_run, detail "
            "FROM operations ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
