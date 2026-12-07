"""
Web server for AI Controller.

Provides a web interface for managing and executing agent commands,
with real-time updates via WebSocket.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..agent_executor import AgentExecutor
from ..session_manager import SessionManager, Session, SessionType, SessionStatus
from ...core.logging import get_logger
from .auth import AuthMiddleware, SecurityHeadersMiddleware, init_auth, websocket_user
from .page_loader import render_template
from .routes.auth import router as auth_router
from .routes.llm import router as llm_router
from .routes.mcp import router as mcp_router
from .routes.integrations import router as integrations_router
from .routes.detection_store import router as detection_store_router
from .routes.triage import router as triage_router
from .routes.detections import router as detections_router
from .routes.agent import router as agent_router
from .routes.usage import router as usage_router
from .routes.reports import router as reports_router
from .routes.audit import router as audit_router
from .routes.operators import router as operators_router
from .routes.setup import router as setup_router

logger = get_logger("sami.ai_controller.web.server")


class _ReloadCancelledErrorFilter(logging.Filter):
    """Hide only the benign lifespan cancellation emitted during debug reload."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage().lower()
        # Starlette serializes cancellation into the shutdown.failed message,
        # so uvicorn logs it as text without exc_info.
        serialized_cancel = (
            "asyncio.exceptions.cancellederror" in message
            and "starlette/routing.py" in message
        )
        if serialized_cancel:
            return False
        exc_info = record.exc_info
        if not exc_info:
            return True
        exc_type = exc_info[0]
        is_cancel = isinstance(exc_type, type) and issubclass(exc_type, asyncio.CancelledError)
        is_lifespan = "lifespan" in message
        return not (is_cancel and is_lifespan)


def _install_reload_cancel_filter() -> None:
    uvicorn_logger = logging.getLogger("uvicorn.error")
    if not any(isinstance(item, _ReloadCancelledErrorFilter) for item in uvicorn_logger.filters):
        uvicorn_logger.addFilter(_ReloadCancelledErrorFilter())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """
    Run startup/shutdown cleanly when uvicorn reloads the worker.

    WatchFiles cancels the worker while Starlette is blocked on the lifespan
    receive queue. Any CancelledError that escapes is sent as
    lifespan.shutdown.failed and printed as ERROR even though the next worker
    starts cleanly. Swallow cancel, clear the pending cancel count (3.11+), and
    finish shutdown without awaiting under cancellation.
    """
    await _web_startup()
    cancelled = False
    try:
        yield
    except asyncio.CancelledError:
        cancelled = True
        logger.info("Web server lifespan cancelled (reload or stop)")
        task = asyncio.current_task()
        if task is not None:
            # Allow Starlette to send lifespan.shutdown.complete after we exit.
            while task.cancelling():
                task.uncancel()
    finally:
        if cancelled:
            _web_shutdown_sync()
        else:
            try:
                await _web_shutdown()
            except asyncio.CancelledError:
                _web_shutdown_sync()
                task = asyncio.current_task()
                if task is not None:
                    while task.cancelling():
                        task.uncancel()


# Create FastAPI app
app = FastAPI(
    title="SamiGPT AI Controller",
    description="Web interface for managing and executing agent commands",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuthMiddleware)
app.include_router(auth_router)
app.include_router(llm_router)
app.include_router(mcp_router)
app.include_router(integrations_router)
app.include_router(detection_store_router)
app.include_router(triage_router)
app.include_router(detections_router)
app.include_router(agent_router)
app.include_router(usage_router)
app.include_router(reports_router)
app.include_router(audit_router)
app.include_router(operators_router)
app.include_router(setup_router)

# Initialize components
executor: Optional[AgentExecutor] = None
session_manager: Optional[SessionManager] = None

# UI behavior flags (e.g., controlled by CLI flags like --debug)
UI_DEBUG_MODE: bool = False
UI_THINKING_MODE: bool = False
MCP_AUTO_START: bool = True

# WebSocket connections by session ID
active_connections: Dict[str, List[WebSocket]] = {}

# Currently running execution tasks keyed by session ID (for cancellation)
running_tasks: Dict[str, asyncio.Task] = {}

mcp_start_task: Optional[asyncio.Task] = None
# Debounced disk flushes for high-frequency progress ticks.
_progress_flush_tasks: Dict[str, asyncio.Task] = {}
_PROGRESS_FLUSH_DELAY_S = 0.4


def _schedule_progress_flush(session_id: str) -> None:
    """Debounce session JSON writes during streaming progress."""
    if not session_manager:
        return
    existing = _progress_flush_tasks.get(session_id)
    if existing and not existing.done():
        existing.cancel()

    async def _flush_later() -> None:
        try:
            await asyncio.sleep(_PROGRESS_FLUSH_DELAY_S)
            await asyncio.to_thread(session_manager.flush_session, session_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Could not flush session %s after progress: %s", session_id, exc)
        finally:
            current = _progress_flush_tasks.get(session_id)
            if current is asyncio.current_task():
                _progress_flush_tasks.pop(session_id, None)

    _progress_flush_tasks[session_id] = asyncio.create_task(_flush_later())


async def _flush_progress_now(session_id: str) -> None:
    """Cancel debounce and write the session immediately (run end)."""
    existing = _progress_flush_tasks.pop(session_id, None)
    if existing and not existing.done():
        existing.cancel()
        try:
            await existing
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
    if session_manager:
        try:
            await asyncio.to_thread(session_manager.flush_session, session_id)
        except Exception as exc:
            logger.debug("Could not flush session %s: %s", session_id, exc)


class CommandRequest(BaseModel):
    """Request to execute a command."""
    command: str
    session_id: Optional[str] = None
    session_name: Optional[str] = None


class UIConfigUpdate(BaseModel):
    """Request to update General settings: display flags and investigation limits."""
    ui_debug: Optional[bool] = None
    ui_thinking: Optional[bool] = None
    max_tool_iterations: Optional[int] = Field(default=None, ge=1, le=200)
    tool_result_chars: Optional[int] = Field(default=None, ge=500, le=200000)
    trace_chars: Optional[int] = Field(default=None, ge=200, le=100000)
    request_timeout_seconds: Optional[int] = Field(default=None, ge=15, le=3600)


def _session_payload(session: Session) -> Dict[str, Any]:
    return session.to_dict()


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def create_app():
    """
    Build the serving app. Used by `python app.py --debug` so each reload
    worker re-reads env and re-initializes after a file change.
    """
    debug_ui = _env_flag("SAMI_DEBUG_UI")
    if debug_ui:
        _install_reload_cancel_filter()
    initialize(
        config_storage_dir=os.environ.get("SAMI_STORAGE_DIR") or None,
        debug_ui=debug_ui,
        mcp_auto_start=_env_flag("SAMI_MCP_AUTO_START", default=True),
        cookie_secure=_env_flag("SAMI_COOKIE_SECURE", default=True),
    )
    return app


def uvicorn_reload_kwargs(root: Path) -> dict:
    """Watch Python sources only. UI files are read from disk on each request."""
    web_dir = root / "src" / "ai_controller" / "web"
    return {
        "reload": True,
        "reload_delay": 1.0,
        "reload_dirs": [str(root / "src")],
        "reload_includes": ["*.py"],
        "reload_excludes": [
            ".*",
            ".git",
            "venv",
            ".venv",
            "data",
            "logs",
            "certs",
            "__pycache__",
            ".pytest_cache",
            "htmlcov",
            "*.pyc",
            "*.log",
            "*.js",
            "*.css",
            "*.html",
            "*.map",
            str(root / "src" / "ai_controller" / "logs"),
            str(web_dir / "static"),
            str(web_dir / "templates"),
        ],
    }


def initialize(
    config_storage_dir: Optional[str] = None,
    debug_ui: bool = False,
    mcp_auto_start: bool = True,
    cookie_secure: bool = True,
):
    """Initialize the web server components."""
    global executor, session_manager, UI_DEBUG_MODE, UI_THINKING_MODE, MCP_AUTO_START
    
    try:
        init_auth(cookie_secure=cookie_secure)
        storage_dir = config_storage_dir or "data/ai_controller"
        from .audit_log import configure_audit_log

        configure_audit_log(Path(storage_dir) / "audit.jsonl")
        session_manager = SessionManager(storage_dir=storage_dir)
        
        # Load config for executor
        from ...core.config_storage import load_config_from_file
        config = load_config_from_file()
        executor = AgentExecutor(config)

        from ..usage import ensure_pricing_file
        try:
            ensure_pricing_file()
        except Exception as exc:
            logger.warning("Could not prepare usage pricing file: %s", exc)

        from ...core.config_storage import get_section
        _ensure_general_defaults()
        stored_general = get_section("general", {})
        UI_DEBUG_MODE = bool(stored_general["debug"]) if "debug" in stored_general else debug_ui
        UI_THINKING_MODE = bool(stored_general.get("thinking", False))
        MCP_AUTO_START = mcp_auto_start
        logger.info(
            "AI Controller web server initialized (ui_debug_mode=%s, storage_dir=%s, mcp_auto_start=%s)",
            UI_DEBUG_MODE,
            config_storage_dir or "default",
            MCP_AUTO_START,
        )
    except Exception:
        logger.exception("Error initializing web server components")
        raise


async def _web_startup():
    """Start the MCP HTTP listener in the background."""
    global mcp_start_task
    if MCP_AUTO_START:
        mcp_start_task = asyncio.create_task(_start_mcp_background())


async def _start_mcp_background() -> None:
    """Start MCP off the lifespan path so a slow bind cannot cancel web startup."""
    try:
        from ...core.config_storage import get_section
        from ...mcp.supervisor import get_supervisor

        mcp_cfg = get_section(
            "mcp",
            {"enabled": True, "auto_start": True, "host": "127.0.0.1", "port": 8082},
        )
        if not (mcp_cfg.get("enabled", True) and mcp_cfg.get("auto_start", True)):
            return
        await asyncio.to_thread(
            get_supervisor().start,
            mcp_cfg.get("host", "127.0.0.1"),
            int(mcp_cfg.get("port", 8082)),
            bool(mcp_cfg.get("tls", True)),
        )
        logger.info("MCP HTTP server auto-started")
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Failed to auto-start MCP HTTP server")


def _web_shutdown_sync() -> None:
    """Cancel background work and stop MCP without awaiting (safe under cancel)."""
    global mcp_start_task
    if mcp_start_task and not mcp_start_task.done():
        mcp_start_task.cancel()
    mcp_start_task = None
    try:
        from ...triage.service import get_service

        get_service().cancel_all()
    except Exception:
        logger.warning("Error stopping the triage poller and worker during shutdown", exc_info=True)
    try:
        from ...mcp.supervisor import get_supervisor

        get_supervisor().stop()
    except Exception:
        logger.warning("Error stopping MCP HTTP server during shutdown", exc_info=True)


async def _web_shutdown():
    """Cleanly stop background tasks."""
    mcp_task = mcp_start_task
    try:
        # Let a triage job in flight finish or be handed back before everything is cancelled.
        from ...triage.service import get_service

        await get_service().shutdown(timeout=5)
    except Exception:
        logger.warning("Error stopping the triage poller and worker", exc_info=True)
    _web_shutdown_sync()
    if mcp_task is not None:
        try:
            await asyncio.shield(mcp_task)
        except asyncio.CancelledError:
            pass
        except Exception:
            logger.debug("Background task ended with error during shutdown", exc_info=True)


# Determine paths
WEB_DIR = Path(__file__).parent
STATIC_DIR = WEB_DIR / "static"
TEMPLATES_DIR = WEB_DIR / "templates"

# Create directories if they don't exist
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

# Mount static files
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


async def broadcast_to_session(session_id: str, message: dict):
    """Broadcast a message to all WebSocket connections for a session."""
    if session_id in active_connections:
        disconnected = []
        for connection in active_connections[session_id]:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"Error sending message to WebSocket: {e}")
                disconnected.append(connection)
        
        # Remove disconnected connections
        for conn in disconnected:
            active_connections[session_id].remove(conn)


def _live_progress(session_id: str, entry_id: str):
    """Update in-memory trace and broadcast; debounce disk writes."""

    async def on_progress(trace):
        payload = {
            "success": True,
            "output": {"text": "", "trace": trace, "partial": True},
            "error": None,
        }
        if session_manager:
            try:
                session_manager.update_entry(
                    session_id,
                    entry_id,
                    result=payload,
                    status=SessionStatus.RUNNING,
                    persist=False,
                )
                _schedule_progress_flush(session_id)
            except Exception as exc:
                logger.debug("Could not store partial trace for %s: %s", entry_id, exc)
        await broadcast_to_session(session_id, {
            "type": "execution_progress",
            "entry_id": entry_id,
            "result": payload,
        })

    return on_progress


@app.get("/setup", response_class=HTMLResponse)
async def setup_page():
    """Serve the setup wizard. Auth middleware decides who may open it."""
    html_path = TEMPLATES_DIR / "setup.html"
    if html_path.exists():
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>Setup</h1><p>setup.html not found</p>", status_code=500)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Serve the sign-in page. Authenticated users go straight to the UI."""
    from .auth import current_user

    if current_user(request):
        return RedirectResponse(url="/", status_code=302)
    html_path = TEMPLATES_DIR / "login.html"
    if html_path.exists():
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>Login</h1><p>login.html not found</p>", status_code=500)


@app.get("/", response_class=HTMLResponse)
async def root():
    """Serve the main controller interface."""
    if (TEMPLATES_DIR / "index.html").exists():
        return HTMLResponse(content=render_template("index.html"))
    return HTMLResponse(content="<h1>AI Controller</h1><p>index.html not found</p>")


def _limit_defaults() -> Dict[str, int]:
    from ...core.config import (
        DEFAULT_MAX_TOOL_ITERATIONS,
        DEFAULT_REQUEST_TIMEOUT_SECONDS,
        DEFAULT_TOOL_RESULT_CHARS,
        DEFAULT_TRACE_CHARS,
    )

    return {
        "max_tool_iterations": DEFAULT_MAX_TOOL_ITERATIONS,
        "tool_result_chars": DEFAULT_TOOL_RESULT_CHARS,
        "trace_chars": DEFAULT_TRACE_CHARS,
        "request_timeout_seconds": DEFAULT_REQUEST_TIMEOUT_SECONDS,
    }


def _ensure_general_defaults() -> None:
    """Write built-in limits into config.json only for keys that are not set yet."""
    from ...core.config_storage import get_section, update_raw_section

    stored = get_section("general", {})
    missing = {key: value for key, value in _limit_defaults().items() if key not in stored}
    if not missing:
        return
    stored.update(missing)
    update_raw_section("general", stored)
    logger.info("Saved default investigation limits: %s", missing)


def _general_settings() -> Dict[str, Any]:
    """Display flags and investigation caps. Missing limits use the built-in defaults."""
    from ...core.config_storage import get_section

    stored = get_section("general", {})
    llm = get_section("llm", {})
    defaults = _limit_defaults()
    rounds = stored.get("max_tool_iterations")
    if rounds in (None, ""):
        rounds = llm.get("max_tool_iterations") or defaults["max_tool_iterations"]
    return {
        "debug": bool(stored.get("debug", False)),
        "thinking": bool(stored.get("thinking", False)),
        "max_tool_iterations": int(rounds),
        "tool_result_chars": int(stored.get("tool_result_chars") or defaults["tool_result_chars"]),
        "trace_chars": int(stored.get("trace_chars") or defaults["trace_chars"]),
        "request_timeout_seconds": int(
            stored.get("request_timeout_seconds") or defaults["request_timeout_seconds"]
        ),
        "defaults": defaults,
    }


def _save_general(updates: Dict[str, Any]) -> Dict[str, Any]:
    from ...core.config_storage import get_section, update_raw_section

    stored = get_section("general", {})
    stored.update(updates)
    update_raw_section("general", stored)
    if "max_tool_iterations" in updates:
        llm = get_section("llm", {})
        if isinstance(llm, dict):
            llm["max_tool_iterations"] = updates["max_tool_iterations"]
            update_raw_section("llm", llm)
    return _general_settings()


@app.get("/api/config")
async def get_ui_config():
    """Return General settings: display flags and investigation limits."""
    settings = _general_settings()
    return JSONResponse(
        content={
            "success": True,
            "ui_debug": UI_DEBUG_MODE,
            "ui_thinking": UI_THINKING_MODE,
            **settings,
        }
    )


@app.post("/api/config")
async def update_ui_config(config: UIConfigUpdate):
    """Persist General settings and apply display flags immediately."""
    global UI_DEBUG_MODE, UI_THINKING_MODE

    updates: Dict[str, Any] = {}
    if config.ui_debug is not None:
        UI_DEBUG_MODE = config.ui_debug
        updates["debug"] = config.ui_debug
        logger.info("Debug mode updated via API: %s", UI_DEBUG_MODE)
    if config.ui_thinking is not None:
        UI_THINKING_MODE = config.ui_thinking
        updates["thinking"] = config.ui_thinking
        logger.info("Thinking view updated via API: %s", UI_THINKING_MODE)
    for key in ("max_tool_iterations", "tool_result_chars", "trace_chars", "request_timeout_seconds"):
        value = getattr(config, key)
        if value is not None:
            updates[key] = value
    settings = _save_general(updates) if updates else _general_settings()
    if any(key in updates for key in ("max_tool_iterations", "tool_result_chars", "trace_chars", "request_timeout_seconds")):
        logger.info("Investigation limits updated: %s", {key: settings[key] for key in updates if key in settings})
    return JSONResponse(
        content={
            "success": True,
            "ui_debug": UI_DEBUG_MODE,
            "ui_thinking": UI_THINKING_MODE,
            **settings,
        }
    )


@app.get("/api/sessions")
async def list_sessions(session_type: Optional[str] = None):
    """List all sessions."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    
    sessions = session_manager.list_sessions()
    if session_type:
        try:
            type_enum = SessionType(session_type)
            sessions = [s for s in sessions if s.session_type == type_enum]
        except ValueError:
            pass
    
    logger.debug(
        "Listing sessions (requested_type=%s, returned_count=%d)",
        session_type,
        len(sessions),
    )
    return JSONResponse(content={
        "success": True,
        "sessions": [_session_payload(s) for s in sessions]
    })


@app.post("/api/sessions")
async def create_session(request: Request):
    """Create a new session."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    
    data = await request.json()
    # Name is optional; blank/missing names get a random UUID in create_session.
    name = data.get("name")
    if isinstance(name, str):
        name = name.strip() or None
    else:
        name = None
    session_type = SessionType(data.get("session_type", "manual"))

    session = session_manager.create_session(name, session_type)

    return JSONResponse(content={
        "success": True,
        "session": _session_payload(session)
    })


@app.get("/api/sessions/{session_id}")
async def get_session(session_id: str):
    """Get a session by ID."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    
    session = session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return JSONResponse(content={
        "success": True,
        "session": _session_payload(session)
    })


@app.patch("/api/sessions/{session_id}")
async def rename_session(session_id: str, request: Request):
    """Rename a session. History and the on-disk file stay in place."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    data = await request.json()
    try:
        session = session_manager.rename_session(session_id, data.get("name"))
    except ValueError as exc:
        detail = str(exc)
        status = 404 if "not found" in detail.lower() else 400
        raise HTTPException(status_code=status, detail=detail) from exc
    return JSONResponse(content={
        "success": True,
        "session": _session_payload(session),
    })


@app.delete("/api/sessions/{session_id}")
async def delete_session(session_id: str):
    """Delete a session and clean up all associated resources."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    
    # Cancel any running tasks for this session
    task = running_tasks.get(session_id)
    if task and not task.done():
        task.cancel()
        logger.info(f"Deleting session {session_id}, cancelling running task")

    # Best-effort: cancel any underlying external process (e.g., cursor-agent)
    if executor:
        try:
            logger.info("Deleting session %s, attempting to cancel external execution process", session_id)
            executor.cancel_current_execution()
        except Exception as e:
            logger.warning("Error cancelling external execution while deleting session %s: %s", session_id, e)
    
    # Close all WebSocket connections for this session
    if session_id in active_connections:
        connections = active_connections[session_id].copy()
        for connection in connections:
            try:
                await connection.close()
            except Exception as e:
                logger.warning(f"Error closing WebSocket for session {session_id}: {e}")
        del active_connections[session_id]
    
    # Clean up task tracking
    running_tasks.pop(session_id, None)
    
    # Delete the session (removes file and cache)
    try:
        logger.info(f"Attempting to delete session {session_id}")
        session_manager.delete_session(session_id)
        
        # Verify file was actually deleted
        session_file = session_manager.sessions_dir / f"{session_id}.json"
        if session_file.exists():
            logger.warning(f"Session file still exists after delete: {session_file}")
            # Try to delete again
            try:
                session_file.unlink()
                logger.info(f"Force deleted session file: {session_file}")
            except Exception as e:
                logger.error(f"Failed to force delete session file: {e}")
        else:
            logger.info(f"Session file successfully deleted: {session_file}")
        
        logger.info(f"Deleted session {session_id} and cleaned up all resources")
        return JSONResponse(content={"success": True, "message": f"Session {session_id} deleted"})
    except ValueError as e:
        logger.error(f"Session {session_id} not found for deletion: {e}")
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.exception(f"Unexpected error deleting session {session_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to delete session: {str(e)}")


@app.post("/api/sessions/{session_id}/stop")
async def stop_session(session_id: str):
    """Best-effort stop for a running session (similar to Ctrl+C)."""
    if not session_manager:
        raise HTTPException(status_code=500, detail="Session manager not initialized")
    
    session = session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    # Cancel any running task for this session
    task = running_tasks.get(session_id)
    if task and not task.done():
        task.cancel()
        logger.info(f"Stop requested for session {session_id}, cancelling running task")
        # Note: The task's finally block will clean up running_tasks entry
    else:
        logger.info(f"Stop requested for session {session_id}, but no active task found")

    # Always attempt to cancel any underlying external process (e.g., cursor-agent),
    # since there is at most one such process tracked globally in the executor.
    if executor:
        try:
            executor.cancel_current_execution()
        except Exception as e:
            logger.warning(f"Error cancelling external execution for session {session_id}: {e}")
    
    # Mark session as stopped to reflect user's intent
    session_manager.update_session_status(session_id, SessionStatus.STOPPED)
    
    # Broadcast stop event to any connected WebSocket clients
    await broadcast_to_session(session_id, {
        "type": "execution_stopped",
        "message": "Session stopped by user"
    })
    
    return JSONResponse(content={"success": True, "status": "stopped"})


async def kickoff_session_command(session_id: str, command_text: str) -> Dict[str, Any]:
    """Parse + start a session command in the background. Returns entry metadata."""
    if not executor or not session_manager:
        raise HTTPException(status_code=500, detail="Server not initialized")

    session = session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    session_name = session.name
    entry = session_manager.add_entry(session_id, command_text)

    await broadcast_to_session(session_id, {
        "type": "execution_started",
        "entry_id": entry.id,
        "command": command_text,
    })

    async def execute_and_update():
        try:
            session_manager.update_session_status(session_id, SessionStatus.RUNNING)

            result = await executor.execute_command(
                command_text,
                on_progress=_live_progress(session_id, entry.id),
                session_id=session_id,
                entry_id=entry.id,
                session_type="manual",
                session_name=session_name,
            )
            await _flush_progress_now(session_id)

            session_manager.update_entry(
                session_id,
                entry.id,
                result=result.to_dict() if result else None,
                status=SessionStatus.COMPLETED if result and result.success else SessionStatus.FAILED,
            )

            final_status = SessionStatus.COMPLETED if result and result.success else SessionStatus.FAILED
            session_manager.update_session_status(session_id, final_status)

            await broadcast_to_session(session_id, {
                "type": "execution_completed",
                "entry_id": entry.id,
                "result": result.to_dict() if result else None,
            })
        except asyncio.CancelledError:
            logger.info(f"Execution task for session {session_id} was cancelled")
            try:
                await _flush_progress_now(session_id)
                current = session_manager.get_session(session_id)
                if current:
                    session_manager.update_entry(
                        session_id,
                        entry.id,
                        status=SessionStatus.STOPPED,
                    )
                    session_manager.update_session_status(session_id, SessionStatus.STOPPED)
                    await broadcast_to_session(session_id, {
                        "type": "execution_failed",
                        "entry_id": entry.id,
                        "error": "Execution stopped by user",
                    })
            except Exception as e:
                logger.warning(f"Session {session_id} may have been deleted during cancellation: {e}")
        except Exception as e:
            logger.exception(f"Error executing command in session {session_id}")
            try:
                await _flush_progress_now(session_id)
                current = session_manager.get_session(session_id)
                if current:
                    session_manager.update_entry(
                        session_id,
                        entry.id,
                        status=SessionStatus.FAILED,
                    )
                    session_manager.update_session_status(session_id, SessionStatus.FAILED)
                    await broadcast_to_session(session_id, {
                        "type": "execution_failed",
                        "entry_id": entry.id,
                        "error": str(e),
                    })
            except Exception as update_error:
                logger.warning(f"Session {session_id} may have been deleted during error handling: {update_error}")
        finally:
            if session_id in running_tasks:
                running_tasks.pop(session_id, None)

    task = asyncio.create_task(execute_and_update())
    running_tasks[session_id] = task
    return {"entry_id": entry.id, "session_id": session_id}


@app.post("/api/sessions/{session_id}/execute")
async def execute_command(session_id: str, command_request: CommandRequest):
    """Execute a command in a session."""
    started = await kickoff_session_command(session_id, command_request.command)
    return JSONResponse(content={
        "success": True,
        "entry_id": started["entry_id"],
        "message": "Command execution started",
    })


@app.websocket("/ws/sessions/{session_id}")
async def websocket_session(websocket: WebSocket, session_id: str):
    """WebSocket endpoint for real-time session updates."""
    if not websocket_user(websocket):
        await websocket.close(code=4401)
        return

    await websocket.accept()
    
    # Add to active connections
    if session_id not in active_connections:
        active_connections[session_id] = []
    active_connections[session_id].append(websocket)
    
    logger.info(f"WebSocket connected for session {session_id}")
    
    try:
        while True:
            # Keep connection alive and handle incoming messages
            data = await websocket.receive_text()
            message = json.loads(data)
            
            # Handle different message types
            if message.get("type") == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        logger.info(f"WebSocket disconnected for session {session_id}")
    except Exception as e:
        logger.exception(f"Error in WebSocket for session {session_id}: {e}")
    finally:
        # Remove from active connections
        if session_id in active_connections:
            if websocket in active_connections[session_id]:
                active_connections[session_id].remove(websocket)
            if not active_connections[session_id]:
                del active_connections[session_id]
