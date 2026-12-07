"""Edit the agent's soul and skills from the console. Every change is written to the audit log."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ....core.logging import get_logger
from ....triage.agent_files import AgentFileError, AgentFiles, Conflict, NotFound, SkillDraft
from ..audit_log import record_agent_change

logger = get_logger("sami.web.agent")

router = APIRouter(prefix="/api/agent", tags=["agent"])


class SoulUpdate(BaseModel):
    text: str = Field(max_length=20000)  # the real limit, with its message, is in agent_files
    digest: str = Field(max_length=64)


class MatchRow(BaseModel):
    field: str = Field(max_length=100)
    pattern: str = Field(max_length=1000)


class CheckRow(BaseModel):
    id: str = Field(max_length=100)
    mandatory: bool = False
    question: str = Field(max_length=2000)


class SkillBody(BaseModel):
    name: str = Field(max_length=100)
    order: int | None = None
    match: List[MatchRow] = Field(default_factory=list, max_length=30)
    context: str = Field(default="", max_length=20000)
    checks: List[CheckRow] = Field(default_factory=list, max_length=100)

    def draft(self) -> SkillDraft:
        return SkillDraft(
            name=self.name, order=self.order, context=self.context,
            match=[row.model_dump() for row in self.match], checks=[row.model_dump() for row in self.checks],
        )


class SkillUpdate(SkillBody):
    digest: str = Field(max_length=64)


class Restore(BaseModel):
    version: str = Field(max_length=100)


async def _call(fn: Callable[[], Any]) -> Any:
    try:
        return await asyncio.to_thread(fn)
    except Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except NotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AgentFileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        logger.exception("Agent files could not be used")
        raise HTTPException(status_code=503, detail=f"File agent tidak bisa diakses: {exc}") from exc


async def _change(request: Request, action: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """Make a change, then record it. A refused change is not recorded."""
    result = await _call(fn)
    user = getattr(request.state, "user", None) or {}
    ip = request.client.host if request.client else ""
    try:
        record_agent_change(str(user.get("username") or ""), ip, action, result["target"], result["old_digest"], result["new_digest"])
    except OSError as exc:  # the file is already saved: say so in the log rather than report a failed save
        logger.warning("The change to %s was made but could not be written to the audit log: %s", result["target"], exc)
    return {"success": True, **result}


@router.get("")
async def overview():
    return {"success": True, **await _call(lambda: AgentFiles().overview())}


@router.put("/soul")
async def save_soul(body: SoulUpdate, request: Request):
    return await _change(request, "saved", lambda: AgentFiles().save_soul(body.text, body.digest))


@router.post("/skills")
async def create_skill(body: SkillBody, request: Request):
    return await _change(request, "created", lambda: AgentFiles().create_skill(body.draft()))


@router.put("/skills/{name}")
async def update_skill(name: str, body: SkillUpdate, request: Request):
    return await _change(request, "saved", lambda: AgentFiles().update_skill(name, body.draft(), body.digest))


@router.delete("/skills/{name}")
async def delete_skill(name: str, request: Request, digest: str = Query(max_length=64)):
    return await _change(request, "deleted", lambda: AgentFiles().delete_skill(name, digest))


@router.get("/skills/{name}/prompt")
async def skill_prompt(name: str):
    return {"success": True, "prompt": await _call(lambda: AgentFiles().prompt(name))}


@router.get("/history/{target}")
async def history(target: str):
    return {"success": True, "versions": await _call(lambda: AgentFiles().history(target))}


@router.get("/history/{target}/{version}")
async def history_version(target: str, version: str):
    return {"success": True, "text": await _call(lambda: AgentFiles().read_version(target, version))}


@router.post("/history/{target}/restore")
async def restore(target: str, body: Restore, request: Request):
    return await _change(request, "restored", lambda: AgentFiles().restore(target, body.version))
