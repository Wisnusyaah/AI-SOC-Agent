"""
Encrypt the secrets inside config.json, so the file alone does not give them away.

On Windows each secret is sealed with DPAPI (``CryptProtectData``) for the signed-in Windows user. There is no
key to store or lose: the file can only be decrypted by the same Windows account on the same machine. A copy
that ends up in a backup, a zip, a chat or a git commit holds ``enc:dpapi:v1:...`` blobs, not credentials.

What this does NOT protect against: code running as you, on your machine, while you are signed in. DPAPI hands
the plain value to any process of the same user. It also does not follow the file to another machine or
account. There the secrets must be entered again (or supplied another way, such as Docker secrets).

Only these keys are sealed: ``api_key``, ``api_token``, ``client_secret``, ``session_secret`` and a few
similar names, plus ``database.url`` when it contains a password. The console password is already an Argon2id hash and stays as it is. Empty values and the
``your-...`` placeholders are left alone.

``SAMIGPT_SECRET_PROTECTION``: ``auto`` (default: DPAPI when available), ``dpapi`` (same, but say so loudly when
it is not available), or ``off`` (plain text, for tests and for platforms without DPAPI).
"""

from __future__ import annotations

import base64
import os
import sys
from typing import Any, Dict

from .logging import get_logger

logger = get_logger("sami.core.protected")

PREFIX = "enc:dpapi:v1:"
_ENTROPY = b"samigpt-config-secret-v1"  # ties a blob to this app, not just to the Windows user
PROTECTED_KEYS = frozenset({
    "api_key", "kibana_api_key", "api_token", "client_secret", "session_secret", "secret", "admin_secret",
})
_PLACEHOLDER_STARTS = ("your-", "replace_with", "changeme", "change-me", "placeholder")


class ProtectedValueError(RuntimeError):
    """A sealed value could not be opened (another Windows user or machine, or a damaged file)."""


# -- backend: Windows DPAPI via ctypes (no dependencies) ----------------------------------
def mode() -> str:
    return (os.getenv("SAMIGPT_SECRET_PROTECTION") or "auto").strip().lower()


def available() -> bool:
    """True when secrets will be sealed on write."""
    return mode() != "off" and sys.platform == "win32"


def _blob(data: bytes):
    import ctypes
    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buffer = ctypes.create_string_buffer(data, len(data))
    return DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer, DataBlob


def _dpapi(data: bytes, encrypt: bool) -> bytes:
    import ctypes

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    source, keep_source, blob_type = _blob(data)
    entropy, keep_entropy, _ = _blob(_ENTROPY)
    out = blob_type()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN: never pop a dialog
    if encrypt:
        ok = crypt32.CryptProtectData(ctypes.byref(source), "SamiGPT", ctypes.byref(entropy), None, None, flags, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(source), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(out))
    del keep_source, keep_entropy
    if not ok:
        raise ProtectedValueError(f"Windows DPAPI refused (error {ctypes.GetLastError()})")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def protect_value(text: str) -> str:
    return PREFIX + base64.b64encode(_dpapi(text.encode("utf-8"), True)).decode("ascii")


def unprotect_value(text: str) -> str:
    if not text.startswith(PREFIX):
        return text
    if sys.platform != "win32":
        raise ProtectedValueError("This value was sealed with Windows DPAPI and can only be opened on Windows.")
    try:
        return _dpapi(base64.b64decode(text[len(PREFIX):]), False).decode("utf-8")
    except ProtectedValueError:
        raise
    except Exception as exc:
        raise ProtectedValueError(f"The sealed value is damaged: {exc}") from exc


def is_protected(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


# -- walking a config dict ---------------------------------------------------------------------
def _wants_sealing(key: str, value: Any, parent: str = "") -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if parent == "database" and key == "url":
        # A database URL is a secret only when it carries a password: scheme://user:password@host/db
        return bool(text) and not is_protected(text) and "://" in text and "@" in text.split("://", 1)[1].split("/", 1)[0] and ":" in text.split("://", 1)[1].split("@", 1)[0]
    if key not in PROTECTED_KEYS:
        return False
    if not text or is_protected(text):
        return False
    lowered = text.lower()
    if lowered.startswith(_PLACEHOLDER_STARTS) or "example.com" in lowered:
        return False
    return not any(marker in text for marker in ("...", "••", "****"))  # a masked display value, not a secret


def has_plaintext_secrets(data: Any, parent: str = "") -> bool:
    if isinstance(data, dict):
        return any(_wants_sealing(k, v, parent) or has_plaintext_secrets(v, k) for k, v in data.items())
    if isinstance(data, list):
        return any(has_plaintext_secrets(item, parent) for item in data)
    return False


def protect_tree(data: Any, parent: str = "") -> Any:
    """A copy of ``data`` with its secrets sealed. A no-op where sealing is off or unavailable."""
    if not available():
        if mode() == "dpapi":
            logger.warning("SAMIGPT_SECRET_PROTECTION=dpapi, but Windows DPAPI is not available here: secrets stay plain text")
        return data
    if isinstance(data, dict):
        return {k: protect_value(v) if _wants_sealing(k, v, parent) else protect_tree(v, k) for k, v in data.items()}
    if isinstance(data, list):
        return [protect_tree(item, parent) for item in data]
    return data


def unprotect_tree(data: Any, _path: str = "") -> Any:
    """A copy of ``data`` with sealed values opened. One that cannot be opened becomes "" and is logged,
    so the app starts and the setting simply shows as not configured, to be entered again."""
    if isinstance(data, dict):
        return {k: unprotect_tree(v, f"{_path}.{k}" if _path else k) for k, v in data.items()}
    if isinstance(data, list):
        return [unprotect_tree(item, _path) for item in data]
    if is_protected(data):
        try:
            return unprotect_value(data)
        except ProtectedValueError as exc:
            logger.warning("Could not open the protected value at %s (%s). Enter it again in Settings.", _path or "?", exc)
            return ""
    return data


def describe() -> Dict[str, Any]:
    """For the settings page."""
    if available():
        return {"mode": "dpapi", "label": "Encrypted with Windows DPAPI (only this Windows account can read it)"}
    if mode() == "off":
        return {"mode": "plaintext", "label": "Stored as plain text (protection is turned off)"}
    return {"mode": "plaintext", "label": "Stored as plain text (encryption is only available on Windows)"}
