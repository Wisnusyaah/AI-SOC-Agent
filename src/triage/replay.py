"""Replay synthetic, analyst-labelled alerts without connecting to Falcon."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from ..api.edr import Detection as EDRDetection
from ..api.edr import DetectionType, Endpoint, Platform, Process
from ..core.config import (
    DEFAULT_MAX_TOOL_ITERATIONS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    DEFAULT_TOOL_RESULT_CHARS,
    DEFAULT_TRACE_CHARS,
)
from ..core.config_storage import get_section
from ..db.engine import database_url, get_engine, reset_engine
from ..db.migrate import ensure_schema
from ..db.models import Detection, Finding, Job
from ..detections.store import DetectionStore
from ..llm.registry import get_active_provider
from ..mcp.client import MCPToolClient
from ..mcp.mcp_server import SamiGPTMCPServer
from .agreement import agreement, analyst_label
from .queue import JobQueue
from .runner import TriageRunner
from .worker import Worker

MAX_DATASET_BYTES = 2 * 1024 * 1024
MAX_CASES = 25
REPLAY_LABELS = frozenset({"true_positive", "false_positive"})
_REQUIRED_ALERT_FIELDS = frozenset({
    "id", "endpoint_id", "created_at", "detection_type", "severity", "description",
})


class ReplayError(ValueError):
    """The replay dataset or target database is not safe to use."""


@dataclass(frozen=True)
class ReplayCase:
    case_id: str
    ground_truth: str
    alert: Dict[str, Any]
    endpoint: Dict[str, Any]

    @property
    def detection_id(self) -> str:
        return str(self.alert["id"])

    def stored_alert(self) -> Dict[str, Any]:
        return {**self.alert, "status": "closed", "resolution": self.ground_truth}


def _validate_case(raw: Any, seen_ids: set[str]) -> ReplayCase:
    if not isinstance(raw, dict):
        raise ReplayError("Each item in cases must be an object.")
    case_id = raw.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ReplayError("Each case needs a non-empty case_id.")
    case_id = case_id.strip()
    if case_id in seen_ids:
        raise ReplayError(f"Duplicate case_id: {case_id}")
    seen_ids.add(case_id)

    ground_truth = raw.get("ground_truth")
    if not isinstance(ground_truth, str) or ground_truth not in REPLAY_LABELS:
        raise ReplayError(
            f"Case {case_id}: ground_truth must be true_positive or false_positive."
        )
    alert = raw.get("alert")
    if not isinstance(alert, dict):
        raise ReplayError(f"Case {case_id}: alert must be an object.")
    missing = _REQUIRED_ALERT_FIELDS - alert.keys()
    if missing:
        raise ReplayError(f"Case {case_id}: alert is missing {', '.join(sorted(missing))}.")
    if any(key in alert for key in ("status", "resolution", "ground_truth")):
        raise ReplayError(
            f"Case {case_id}: keep status, resolution, and ground_truth outside alert."
        )
    alert_id = alert.get("id")
    endpoint_id = alert.get("endpoint_id")
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ReplayError(f"Case {case_id}: alert.id must be a non-empty string.")
    if not isinstance(endpoint_id, str) or not endpoint_id.strip():
        raise ReplayError(f"Case {case_id}: alert.endpoint_id must be a non-empty string.")
    if len(alert_id) > 255 or len(endpoint_id) > 128:
        raise ReplayError(f"Case {case_id}: alert.id or endpoint_id exceeds the database limit.")
    if not alert_id.startswith("offline:"):
        raise ReplayError(f"Case {case_id}: alert.id must start with 'offline:'.")
    if not endpoint_id.startswith("offline:"):
        raise ReplayError(f"Case {case_id}: alert.endpoint_id must start with 'offline:'.")
    alert_text = json.dumps(alert, ensure_ascii=False, default=str).casefold()
    if ground_truth.casefold() in alert_text or case_id.casefold() in alert_text:
        raise ReplayError(
            f"Case {case_id}: keep ground_truth and case_id out of alert data."
        )
    if not isinstance(alert.get("falcon_alert", {}), dict):
        raise ReplayError(f"Case {case_id}: falcon_alert must be an object.")
    falcon_alert = alert.get("falcon_alert", {})
    if _contains_label_metadata(falcon_alert):
        raise ReplayError(
            f"Case {case_id}: do not put case ids or analyst labels inside alert data."
        )
    if not isinstance(alert.get("process", {}), dict):
        raise ReplayError(f"Case {case_id}: process must be an object.")
    endpoint = raw.get("endpoint", {})
    if not isinstance(endpoint, dict):
        raise ReplayError(f"Case {case_id}: endpoint must be an object.")

    try:
        DetectionType(str(alert["detection_type"]))
        Platform(str(endpoint.get("platform", "other")))
        datetime.fromisoformat(str(alert["created_at"]).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ReplayError(f"Case {case_id}: invalid detection_type, platform, or created_at.") from exc
    return ReplayCase(case_id, ground_truth, dict(alert), dict(endpoint))


def _contains_label_metadata(value: Any) -> bool:
    forbidden = {"ground_truth", "analyst_label", "resolution", "case_id"}
    if isinstance(value, dict):
        return any(
            str(key).casefold() in forbidden or _contains_label_metadata(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_contains_label_metadata(item) for item in value)
    return False


def load_dataset(path: Path) -> List[ReplayCase]:
    """Load a bounded JSON dataset whose analyst labels are stored separately from alerts."""
    if path.stat().st_size > MAX_DATASET_BYTES:
        raise ReplayError(f"Dataset exceeds the {MAX_DATASET_BYTES // 1024 // 1024} MB limit.")
    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ReplayError(f"Dataset is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ReplayError('Dataset must be an object with a "cases" list.')
    if not data["cases"]:
        raise ReplayError("Dataset must contain at least one case.")
    if len(data["cases"]) > MAX_CASES:
        raise ReplayError(f"Dataset is limited to {MAX_CASES} cases per run.")
    seen_ids: set[str] = set()
    cases = [_validate_case(item, seen_ids) for item in data["cases"]]
    detection_ids = [case.detection_id for case in cases]
    if len(set(detection_ids)) != len(detection_ids):
        raise ReplayError("Each alert.id must be unique.")
    return cases


def _safe_database_path(path: Path) -> Path:
    target = path.expanduser()
    if target.exists() or target.is_symlink():
        raise ReplayError(f"Replay database already exists; choose a new path: {target}")
    if Path(str(target) + "-wal").exists() or Path(str(target) + "-shm").exists():
        raise ReplayError(f"SQLite sidecar already exists for replay database: {target}")

    configured = sa.engine.make_url(database_url())
    if configured.get_backend_name() == "sqlite" and configured.database not in (None, "", ":memory:"):
        active_path = Path(configured.database).expanduser().resolve()
        if target.resolve() == active_path:
            raise ReplayError("Replay database must not be the application's configured database.")
    return target.resolve()


def _as_datetime(value: Any) -> Optional[datetime]:
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class ReplayEDRClient:
    """In-memory EDR adapter. It has no HTTP client and intentionally has no NGSIEM method."""

    def __init__(self, cases: List[ReplayCase]):
        self._detections: Dict[str, EDRDetection] = {}
        self._endpoints: Dict[str, Endpoint] = {}
        for case in cases:
            alert = case.stored_alert()
            process_data = alert.get("process") or {}
            process = Process(
                pid=int(process_data.get("pid") or 0),
                name=str(process_data.get("name") or ""),
                path=process_data.get("path"),
                user=process_data.get("user"),
                command_line=process_data.get("command_line"),
            )
            endpoint_id = str(alert["endpoint_id"])
            hostname = str(alert.get("hostname") or endpoint_id)
            raw = dict(alert.get("falcon_alert") or {})
            raw.update({
                "status": "closed",
                "resolution": case.ground_truth,
                "composite_id": case.detection_id,
                "created_timestamp": str(alert["created_at"]),
                "device": {
                    **(raw.get("device") if isinstance(raw.get("device"), dict) else {}),
                    "device_id": endpoint_id,
                    "hostname": hostname,
                },
                "name": str(alert.get("description") or ""),
                "severity_name": str(alert.get("severity") or ""),
                "filename": process.name,
                "filepath": process.path,
                "cmdline": process.command_line,
                "user_name": process.user,
                "sha256": alert.get("file_hash"),
            })
            created_at = _as_datetime(alert["created_at"])
            if created_at is None:
                raise ReplayError(f"Case {case.case_id}: created_at is required.")
            self._detections[case.detection_id] = EDRDetection(
                id=case.detection_id,
                endpoint_id=endpoint_id,
                created_at=created_at,
                detection_type=DetectionType(str(alert["detection_type"])),
                severity=str(alert["severity"]) if alert.get("severity") is not None else None,
                description=str(alert["description"]) if alert.get("description") is not None else None,
                file_hash=alert.get("file_hash"),
                process=process,
                raw=raw,
            )
            endpoint_data = case.endpoint
            platform = Platform(str(endpoint_data.get("platform", "other")))
            self._endpoints[endpoint_id] = Endpoint(
                id=endpoint_id,
                hostname=str(endpoint_data.get("hostname") or hostname),
                platform=platform,
                last_seen=_as_datetime(endpoint_data.get("last_seen")),
                primary_user=endpoint_data.get("primary_user") or process.user,
                is_isolated=bool(endpoint_data.get("is_isolated", False)),
            )

    def get_detection_details(self, detection_id: str) -> EDRDetection:
        try:
            return self._detections[detection_id]
        except KeyError as exc:
            raise KeyError(f"Replay alert not found: {detection_id}") from exc

    def get_endpoint_summary(self, endpoint_id: str) -> Endpoint:
        try:
            return self._endpoints[endpoint_id]
        except KeyError as exc:
            raise KeyError(f"Replay endpoint not found: {endpoint_id}") from exc

    def list_endpoints(self, limit: int = 50) -> List[Endpoint]:
        return list(self._endpoints.values())[:max(0, limit)]

    def list_detections(
        self,
        endpoint_id: Optional[str] = None,
        limit: int = 50,
        only_open: bool = False,
    ) -> List[EDRDetection]:
        detections = sorted(self._detections.values(), key=lambda item: item.created_at, reverse=True)
        if endpoint_id:
            detections = [item for item in detections if item.endpoint_id == endpoint_id]
        if only_open:
            detections = [item for item in detections if (item.raw or {}).get("status") != "closed"]
        return detections[:max(0, limit)]


def _configured_runner(server: SamiGPTMCPServer, provider: Any = None) -> TriageRunner:
    if provider is None:
        provider = get_active_provider()
    model = getattr(provider, "_model", None)
    if callable(model) and not model():
        raise ReplayError("No model is configured for the active AI provider.")
    llm_cfg = get_section("llm", {})
    general = get_section("general", {})
    return TriageRunner(
        provider,
        MCPToolClient(server=server),
        max_tool_iterations=general.get("max_tool_iterations")
        or llm_cfg.get("max_tool_iterations", DEFAULT_MAX_TOOL_ITERATIONS),
        tool_result_chars=general.get("tool_result_chars", DEFAULT_TOOL_RESULT_CHARS),
        trace_chars=general.get("trace_chars", DEFAULT_TRACE_CHARS),
        request_timeout_seconds=general.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS),
        hide_analyst_decisions=True,
        mask_emails=True,
        intel=None,
    )


def _percentage(agree: int, compared: int) -> Optional[int]:
    return round(100 * agree / compared) if compared else None


async def run_replay(
    cases: List[ReplayCase],
    database_path: Path,
    provider: Any,
) -> Dict[str, Any]:
    """Run the actual triage pipeline against local fixture tools and a new SQLite database."""
    target = _safe_database_path(database_path)
    engine = get_engine(f"sqlite:///{target.as_posix()}")
    try:
        ensure_schema(engine)
        store = DetectionStore(engine)
        ingested = store.ingest([case.stored_alert() for case in cases], source="replay")
        if ingested.new != len(cases):
            raise ReplayError(
                f"Expected {len(cases)} distinct alerts, but only {ingested.new} were queued "
                f"({ingested.duplicates} deduplicated). Use distinct synthetic alert data."
            )

        queue = JobQueue(engine, max_attempts=1)
        if queue.enqueue_new() != len(cases):
            raise ReplayError("Could not queue every replay case.")
        server = SamiGPTMCPServer(edr_client=ReplayEDRClient(cases))
        runner = _configured_runner(server, provider)
        worker = Worker(queue, runner, concurrency=1, idle_interval=0.02, name="offline-replay")
        await worker.run(asyncio.Event(), drain=True)

        with engine.connect() as connection:
            rows = connection.execute(
                sa.select(
                    Detection.id,
                    Job.state,
                    Job.last_error,
                    Finding.verdict,
                    Finding.model_verdict,
                    Finding.verdict_note,
                )
                .join(Job, Job.detection_id == Detection.id)
                .outerjoin(Finding, Finding.job_id == Job.id)
                .where(Detection.source == "replay")
            ).all()
        by_detection = {row.id: row for row in rows}

        case_results = []
        model_compared = model_agree = final_compared = final_agree = 0
        for case in cases:
            row = by_detection.get(case.detection_id)
            model_verdict = row.model_verdict if row else None
            final_verdict = row.verdict if row else None
            label = analyst_label("closed", case.ground_truth)
            model_match = agreement(model_verdict or "", label)
            final_match = agreement(final_verdict or "", label)
            if model_match is not None:
                model_compared += 1
                model_agree += model_match == "agree"
            if final_match is not None:
                final_compared += 1
                final_agree += final_match == "agree"
            case_results.append({
                "case_id": case.case_id,
                "ground_truth": case.ground_truth,
                "job_state": row.state if row else "missing",
                "model_verdict": model_verdict,
                "final_verdict": final_verdict,
                "model_agreement": model_match or "not_compared",
                "final_agreement": final_match or "not_compared",
                "verdict_note": row.verdict_note if row else None,
                "error": row.last_error if row and row.state == "failed" else None,
            })
        return {
            "database": str(target),
            "provider": getattr(provider, "provider_id", "configured"),
            "mode": "synthetic replay; no Falcon, NGSIEM, or threat-intel calls",
            "cases": case_results,
            "metrics": {
                "model_verdict": {
                    "compared": model_compared,
                    "agree": model_agree,
                    "agreement_percent": _percentage(model_agree, model_compared),
                },
                "after_scoring": {
                    "compared": final_compared,
                    "agree": final_agree,
                    "agreement_percent": _percentage(final_agree, final_compared),
                },
            },
        }
    finally:
        reset_engine()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Replay synthetic labelled alerts through triage without connecting to Falcon."
    )
    parser.add_argument("--input", required=True, type=Path, help="JSON dataset with cases and separate ground_truth")
    parser.add_argument("--database", required=True, type=Path, help="New SQLite path; existing files are refused")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        cases = load_dataset(args.input)
        target = _safe_database_path(args.database)
        provider = get_active_provider()
        report = asyncio.run(run_replay(cases, target, provider))
    except (OSError, ReplayError, ValueError, RuntimeError) as exc:
        print(f"Offline replay failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if all(item["job_state"] == "succeeded" for item in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
