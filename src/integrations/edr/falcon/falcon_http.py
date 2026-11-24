"""
Low-level HTTP client for the CrowdStrike Falcon API.

Handles OAuth2 client-credentials auth (token cached until shortly before
expiry), URL building and error mapping. Token refresh on a 401 is retried once.

Cloud base URLs:
  US-1  https://api.crowdstrike.com
  US-2  https://api.us-2.crowdstrike.com
  EU-1  https://api.eu-1.crowdstrike.com
  GOV-1 https://api.laggar.gcw.crowdstrike.com
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import requests

from ....core.errors import IntegrationError
from ....core.logging import get_logger

logger = get_logger("sami.integrations.falcon.http")


@dataclass
class FalconHttpClient:
    """OAuth2 client-credentials HTTP client for Falcon."""

    base_url: str
    client_id: str
    client_secret: str
    timeout_seconds: int = 30
    verify_ssl: bool = True
    _token: Optional[str] = field(default=None, init=False, repr=False)
    _token_expiry: float = field(default=0.0, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")

    # -- auth ---------------------------------------------------------------
    def _authenticate(self, force: bool = False) -> str:
        with self._lock:
            if not force and self._token and time.time() < self._token_expiry - 30:
                return self._token
            try:
                r = requests.post(
                    f"{self.base_url}/oauth2/token",
                    data={"client_id": self.client_id, "client_secret": self.client_secret},
                    timeout=self.timeout_seconds,
                    verify=self.verify_ssl,
                )
            except requests.RequestException as e:
                raise IntegrationError(f"Falcon auth request failed: {e}") from e
            if r.status_code != 201:
                raise IntegrationError(f"Falcon auth failed ({r.status_code}): {r.text[:300]}")
            body = r.json()
            self._token = body["access_token"]
            self._token_expiry = time.time() + int(body.get("expires_in", 1800))
            return self._token

    # -- requests -----------------------------------------------------------
    def request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        for attempt in (1, 2):
            headers = {
                "Authorization": f"Bearer {self._authenticate(force=attempt == 2)}",
                "Accept": "application/json",
            }
            try:
                r = requests.request(
                    method, url, headers=headers, params=params, json=json,
                    timeout=self.timeout_seconds, verify=self.verify_ssl,
                )
            except requests.RequestException as e:
                raise IntegrationError(f"Falcon request failed: {method} {path}: {e}") from e
            if r.status_code == 401 and attempt == 1:
                continue  # token expired/revoked: re-auth once
            break
        if r.status_code >= 400:
            raise IntegrationError(f"Falcon {method} {path} -> {r.status_code}: {r.text[:300]}")
        try:
            return r.json()
        except ValueError as e:
            raise IntegrationError(f"Falcon {method} {path}: non-JSON response") from e

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("GET", path, params=params)

    def post(
        self,
        path: str,
        json: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self.request("POST", path, params=params, json=json)

    def delete(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.request("DELETE", path, params=params)
