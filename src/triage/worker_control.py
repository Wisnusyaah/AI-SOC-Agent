"""Persistent desired state for the triage poller and job worker."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Protocol, TypedDict

from sqlalchemy.engine import Engine

from ..db.engine import get_engine, session_scope
from ..db.migrate import ensure_schema
from ..db.models import WorkerControl
from .ngsiem import MAX_NGSIEM_WINDOW_HOURS

_CONTROL_ID = 1
_COMPONENT_FIELDS = {
    "poller": "poller_enabled",
    "worker": "worker_enabled",
}
_SETTING_FIELDS = (
    "poll_interval_seconds",
    "hours_back",
    "include_closed",
    "max_alerts",
    "concurrency",
    "ngsiem_max_window_hours",
)


class WorkerControls(TypedDict):
    poller_enabled: bool
    worker_enabled: bool
    poll_interval_seconds: float
    hours_back: int
    include_closed: bool
    max_alerts: int
    concurrency: int
    ngsiem_max_window_hours: int
    settings_configured: bool


class WorkerControlReader(Protocol):
    def get(self) -> Mapping[str, Any]: ...


class WorkerControlStore:
    def __init__(self, engine: Optional[Engine] = None) -> None:
        self.engine = ensure_schema(engine or get_engine())

    def get(self) -> WorkerControls:
        with session_scope(self.engine) as session:
            row = session.get(WorkerControl, _CONTROL_ID)
            if row is None:
                raise RuntimeError("The triage worker control row is missing from the database.")
            return {
                "poller_enabled": row.poller_enabled,
                "worker_enabled": row.worker_enabled,
                "poll_interval_seconds": row.poll_interval_seconds,
                "hours_back": row.hours_back,
                "include_closed": row.include_closed,
                "max_alerts": row.max_alerts,
                "concurrency": row.concurrency,
                "ngsiem_max_window_hours": row.ngsiem_max_window_hours,
                "settings_configured": row.settings_configured,
            }

    def set_enabled(self, component: str, enabled: bool) -> WorkerControls:
        field = _COMPONENT_FIELDS.get(component)
        if field is None:
            raise ValueError(f"Unknown triage component: {component}")
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        with session_scope(self.engine) as session:
            row = session.get(WorkerControl, _CONTROL_ID)
            if row is None:
                raise RuntimeError("The triage worker control row is missing from the database.")
            setattr(row, field, enabled)
        return self.get()

    def initialize_settings(self, settings: Dict[str, float | int | bool]) -> WorkerControls:
        self._validate_settings(settings)
        with session_scope(self.engine) as session:
            row = session.get(WorkerControl, _CONTROL_ID)
            if row is None:
                raise RuntimeError("The triage worker control row is missing from the database.")
            if not row.settings_configured:
                for field in _SETTING_FIELDS:
                    setattr(row, field, settings[field])
        return self.get()

    def update_settings(self, settings: Dict[str, float | int | bool]) -> WorkerControls:
        self._validate_settings(settings)
        with session_scope(self.engine) as session:
            row = session.get(WorkerControl, _CONTROL_ID)
            if row is None:
                raise RuntimeError("The triage worker control row is missing from the database.")
            for field in _SETTING_FIELDS:
                setattr(row, field, settings[field])
            row.settings_configured = True
        return self.get()

    @staticmethod
    def _validate_settings(settings: Dict[str, float | int | bool]) -> None:
        if set(settings) != set(_SETTING_FIELDS):
            raise ValueError("All poller and worker settings must be provided.")
        if type(settings["poll_interval_seconds"]) not in (int, float) or settings["poll_interval_seconds"] < 1:
            raise ValueError("poll_interval_seconds must be at least one second.")
        if type(settings["hours_back"]) is not int or settings["hours_back"] < 1:
            raise ValueError("hours_back must be a positive whole number.")
        if type(settings["include_closed"]) is not bool:
            raise ValueError("include_closed must be a boolean.")
        if type(settings["max_alerts"]) is not int or settings["max_alerts"] < 1:
            raise ValueError("max_alerts must be a positive whole number.")
        if type(settings["concurrency"]) is not int or settings["concurrency"] < 1:
            raise ValueError("concurrency must be a positive whole number.")
        if (
            type(settings["ngsiem_max_window_hours"]) is not int
            or not 1 <= settings["ngsiem_max_window_hours"] <= MAX_NGSIEM_WINDOW_HOURS
        ):
            raise ValueError(
                f"ngsiem_max_window_hours must be a whole number from 1 to {MAX_NGSIEM_WINDOW_HOURS}."
            )
