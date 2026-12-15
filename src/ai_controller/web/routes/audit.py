"""Chronological audit of sign-ins, chats, and changes to the agent."""

from __future__ import annotations

from fastapi import APIRouter

from ..audit_log import build_audit, read_agent_changes, read_reports, read_signins

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
async def get_audit():
    from ..server import session_manager

    sessions = session_manager.list_sessions() if session_manager is not None else []
    return build_audit(read_signins(), sessions, read_agent_changes(), reports=read_reports())
