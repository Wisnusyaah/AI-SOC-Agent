"""
Session manager for storing and managing agent execution sessions.

Stores sessions in JSON files on the filesystem.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field, fields
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from ..core.logging import get_logger

logger = get_logger("sami.ai_controller.session_manager")


class SessionType(Enum):
    """Types of sessions."""
    MANUAL = "manual"


class SessionStatus(Enum):
    """Status of a session."""
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STOPPED = "stopped"
    PENDING = "pending"


@dataclass
class SessionEntry:
    """Represents a single execution entry in a session."""
    id: str
    command: str
    timestamp: datetime
    result: Optional[Dict[str, Any]] = None
    status: SessionStatus = SessionStatus.PENDING
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data["status"] = self.status.value
        return data
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SessionEntry:
        """Create from dictionary."""
        data = data.copy()
        data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        data["status"] = SessionStatus(data["status"])
        return cls(**data)


@dataclass
class Session:
    """Represents an agent execution session."""
    id: str
    name: str
    session_type: SessionType
    status: SessionStatus
    created_at: datetime
    updated_at: datetime
    entries: List[SessionEntry] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        data = asdict(self)
        data["session_type"] = self.session_type.value
        data["status"] = self.status.value
        data["created_at"] = self.created_at.isoformat()
        data["updated_at"] = self.updated_at.isoformat()
        data["entries"] = [entry.to_dict() for entry in self.entries]
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Session:
        """Create from dictionary."""
        data = data.copy()
        try:
            data["session_type"] = SessionType(data["session_type"])
        except ValueError:  # a session saved by the removed autorun feature is shown as a normal one
            data["session_type"] = SessionType.MANUAL
        data["status"] = SessionStatus(data["status"])
        data["created_at"] = datetime.fromisoformat(data["created_at"])
        data["updated_at"] = datetime.fromisoformat(data["updated_at"])
        data["entries"] = [SessionEntry.from_dict(entry) for entry in data.get("entries", [])]
        allowed = {item.name for item in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in allowed})


class SessionManager:
    """Manages agent execution sessions."""
    
    def __init__(self, storage_dir: str = "data/ai_controller"):
        """Initialize the session manager."""
        self.storage_dir = Path(storage_dir)
        self.sessions_dir = self.storage_dir / "sessions"
        
        # Create directories if they don't exist
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        
        # In-memory cache
        self._sessions: Dict[str, Session] = {}
        self._load_all()
    
    def _load_all(self):
        """Load all sessions from disk."""
        # Load sessions
        for session_file in self.sessions_dir.glob("*.json"):
            try:
                with open(session_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    session = Session.from_dict(data)
                    self._sessions[session.id] = session
            except Exception as e:
                logger.error(f"Failed to load session from {session_file}: {e}")
        
        logger.info(f"Loaded {len(self._sessions)} sessions")
    
    def create_session(
        self,
        name: Optional[str] = None,
        session_type: SessionType = SessionType.MANUAL,
    ) -> Session:
        """Create a new session.

        If name is missing or blank, the session id (a random UUID) is used as the name.
        """
        session_id = str(uuid4())
        resolved_name = (name or "").strip() or session_id
        session = Session(
            id=session_id,
            name=resolved_name,
            session_type=session_type,
            status=SessionStatus.PENDING,
            created_at=datetime.now(),
            updated_at=datetime.now(),
        )
        
        self._sessions[session.id] = session
        self._save_session(session)
        
        logger.info("Created session: %s (%s, type=%s)", session.id, session.name, session.session_type.value)
        return session

    def rename_session(self, session_id: str, name: str) -> Session:
        """Rename a session without touching its history."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        resolved = (name or "").strip()
        if not resolved:
            raise ValueError("Session name is required")
        session.name = resolved
        session.updated_at = datetime.now()
        self._save_session(session)
        logger.info("Renamed session %s to %s", session.id, session.name)
        return session

    def get_session(self, session_id: str) -> Optional[Session]:
        """Get a session by ID."""
        return self._sessions.get(session_id)
    
    def list_sessions(self, session_type: Optional[SessionType] = None) -> List[Session]:
        """List all sessions, optionally filtered by type."""
        sessions = list(self._sessions.values())
        if session_type:
            sessions = [s for s in sessions if s.session_type == session_type]
        return sorted(sessions, key=lambda s: s.updated_at, reverse=True)
    
    def add_entry(self, session_id: str, command: str, result: Optional[Dict[str, Any]] = None) -> SessionEntry:
        """Add an entry to a session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        entry = SessionEntry(
            id=str(uuid4()),
            command=command,
            timestamp=datetime.now(),
            result=result,
            status=SessionStatus.COMPLETED if result else SessionStatus.PENDING
        )
        
        session.entries.append(entry)
        session.updated_at = datetime.now()
        session.status = SessionStatus.RUNNING if not result else SessionStatus.COMPLETED

        logger.debug(
            "Added entry %s to session %s (command=%s, immediate_status=%s)",
            entry.id,
            session_id,
            command,
            session.status.value,
        )

        self._save_session(session)
        
        return entry

    def update_entry(
        self,
        session_id: str,
        entry_id: str,
        result: Optional[Dict[str, Any]] = None,
        status: Optional[SessionStatus] = None,
        *,
        persist: bool = True,
    ):
        """Update an entry in a session.

        When persist=False, only the in-memory cache is updated (used for
        high-frequency LLM progress ticks). Call flush_session later.
        """
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        entry = next((e for e in session.entries if e.id == entry_id), None)
        if not entry:
            raise ValueError(f"Entry {entry_id} not found in session {session_id}")
        
        if result is not None:
            entry.result = result
        if status is not None:
            entry.status = status
        
        session.updated_at = datetime.now()
        logger.debug(
            "Updated entry %s in session %s (status=%s, has_result=%s)",
            entry_id,
            session_id,
            entry.status.value,
            result is not None,
        )
        if persist:
            self._save_session(session)

    def flush_session(self, session_id: str) -> None:
        """Write the cached session to disk if it exists."""
        session = self.get_session(session_id)
        if session is None:
            return
        self._save_session(session)
    
    def update_session_status(self, session_id: str, status: SessionStatus):
        """Update session status."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        session.status = status
        session.updated_at = datetime.now()
        logger.debug("Updated session %s status to %s", session_id, status.value)
        self._save_session(session)
    
    def delete_session(self, session_id: str):
        """Delete a session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        # Delete file
        session_file = self.sessions_dir / f"{session_id}.json"
        if session_file.exists():
            try:
                session_file.unlink()
                logger.info(f"Deleted session file: {session_file}")
            except Exception as e:
                logger.error(f"Failed to delete session file {session_file}: {e}")
                raise
        else:
            logger.warning(f"Session file does not exist: {session_file}")
        
        # Remove from cache
        if session_id in self._sessions:
            del self._sessions[session_id]
            logger.info(f"Removed session {session_id} from cache")
        else:
            logger.warning(f"Session {session_id} not in cache")
        
        logger.info(f"Successfully deleted session: {session_id}")
    
    def clear_session_entries(self, session_id: str):
        """Clear all entries from a session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session {session_id} not found")
        
        session.entries = []
        session.updated_at = datetime.now()
        logger.info(f"Cleared all entries from session: {session_id}")
        self._save_session(session)
    
    def _save_session(self, session: Session):
        """Save a session to disk."""
        session_file = self.sessions_dir / f"{session.id}.json"
        with open(session_file, "w", encoding="utf-8") as f:
            json.dump(session.to_dict(), f, indent=2)
