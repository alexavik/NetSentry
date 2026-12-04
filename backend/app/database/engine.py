"""Database engine, safe transactions, schema versioning, retention, and backup.

Uses standard SQLAlchemy synchronous Engine + a dedicated single-thread executor
wrapped in an async interface so it runs with zero native C dependencies (no greenlet)
across Python 3.14, Termux Android, Linux, and Windows.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
from typing import Any, AsyncIterator

from sqlalchemy import create_engine, delete, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.security import safe_resolve_path
from backend.app.database.models import (
    AIAnalysisHistory,
    Base,
    DeviceHistory,
    NetworkEvent,
    SchemaVersion,
    ThreatIntelResult,
    TrafficMeasurement,
)

CURRENT_SCHEMA_VERSION = 1


class AsyncSessionAdapter:
    """Async facade delegating SQLAlchemy Session calls to a single DB worker thread."""

    def __init__(self, session: Session, executor: ThreadPoolExecutor) -> None:
        self._session = session
        self._executor = executor

    async def _run(self, fn, *args, **kwargs):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, lambda: fn(*args, **kwargs))

    def add(self, instance: Any) -> None:
        self._session.add(instance)

    async def execute(self, stmt: Any, *args, **kwargs):
        return await self._run(self._session.execute, stmt, *args, **kwargs)

    async def scalar(self, stmt: Any, *args, **kwargs):
        return await self._run(self._session.scalar, stmt, *args, **kwargs)

    async def scalars(self, stmt: Any, *args, **kwargs):
        res = await self._run(self._session.scalars, stmt, *args, **kwargs)
        # Materialize inside DB thread via .all() wrapper if needed; ScalarResult is safe once fetched
        return res

    async def flush(self) -> None:
        await self._run(self._session.flush)

    async def commit(self) -> None:
        await self._run(self._session.commit)

    async def rollback(self) -> None:
        await self._run(self._session.rollback)

    async def refresh(self, instance: Any, attribute_names: list[str] | None = None) -> None:
        await self._run(self._session.refresh, instance, attribute_names)

    async def close(self) -> None:
        await self._run(self._session.close)


class DatabaseManager:
    """SQLite manager with WAL mode, schema versioning, retention, and backups."""

    def __init__(self, db_url: str, data_dir: Path) -> None:
        normalized_url = db_url.replace("sqlite+aiosqlite://", "sqlite://")
        self.db_url = normalized_url
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsentry-db")
        self.engine: Engine = create_engine(
            normalized_url,
            echo=False,
            future=True,
            connect_args={"timeout": 15, "check_same_thread": False},
        )
        self._configure_sqlite_pragmas()
        self.session_factory = sessionmaker(
            bind=self.engine,
            class_=Session,
            expire_on_commit=False,
            autoflush=False,
        )

    def _configure_sqlite_pragmas(self) -> None:
        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _connection_record) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.close()

    async def initialize(self) -> None:
        """Create schema and record schema version if needed."""
        loop = asyncio.get_running_loop()

        def _create_all() -> None:
            Base.metadata.create_all(self.engine)

        await loop.run_in_executor(self._executor, _create_all)

        async with self.session() as db:
            existing = await db.scalar(
                select(SchemaVersion).where(SchemaVersion.version == CURRENT_SCHEMA_VERSION)
            )
            if not existing:
                db.add(
                    SchemaVersion(
                        version=CURRENT_SCHEMA_VERSION,
                        description="Initial NetSentry schema v1",
                    )
                )
                await db.commit()

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSessionAdapter]:
        loop = asyncio.get_running_loop()
        raw_session = await loop.run_in_executor(self._executor, self.session_factory)
        adapter = AsyncSessionAdapter(raw_session, self._executor)
        try:
            yield adapter
        except Exception:
            await adapter.rollback()
            raise
        finally:
            await adapter.close()

    async def apply_retention(self, retention_days: int) -> dict[str, int]:
        """Delete time-series/cache rows older than retention_days."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
        removed: dict[str, int] = {}
        async with self.session() as db:
            for label, model, col in [
                ("traffic_measurements", TrafficMeasurement, TrafficMeasurement.timestamp),
                ("device_history", DeviceHistory, DeviceHistory.timestamp),
                ("network_events", NetworkEvent, NetworkEvent.timestamp),
                ("threat_intel_results", ThreatIntelResult, ThreatIntelResult.queried_at),
                ("ai_analysis_history", AIAnalysisHistory, AIAnalysisHistory.created_at),
            ]:
                res = await db.execute(delete(model).where(col < cutoff))
                removed[label] = res.rowcount or 0
            await db.commit()
        return removed

    async def create_backup(self, filename: str | None = None) -> Path:
        """Create a safe SQLite backup file inside data_dir."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target_name = filename or f"netsentry-backup-{ts}.db"
        target_path = safe_resolve_path(self.data_dir, target_name)

        db_file = self.data_dir / "netsentry.db"
        if ":///" in self.db_url and ":memory:" not in self.db_url:
            raw_path = self.db_url.split(":///", 1)[1]
            candidate = Path(raw_path)
            if candidate.exists():
                db_file = candidate

        loop = asyncio.get_running_loop()

        def _checkpoint_and_copy() -> None:
            with self.engine.begin() as conn:
                conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE);"))
            if db_file.exists():
                shutil.copy2(db_file, target_path)
            else:
                target_path.touch()

        await loop.run_in_executor(self._executor, _checkpoint_and_copy)
        return target_path

    async def close(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._executor, self.engine.dispose)
        self._executor.shutdown(wait=False)
