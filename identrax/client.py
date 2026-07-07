"""The org-surface client (blueprint §10.1): key + secret in, automatic
token refresh, methods mirroring the API. Standard library only."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Optional


class IdentraxError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class Identrax:
    def __init__(self, base_url: str, key_id: str, secret: str):
        self.base_url = base_url.rstrip("/")
        self.key_id = key_id
        self.secret = secret
        self._token: Optional[str] = None
        self._expires_at = 0.0

    # ---- transport -----------------------------------------------------------

    def _raw(self, method: str, path: str, body: Any = None, headers: Optional[dict] = None) -> Any:
        payload = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.base_url + path, data=payload, method=method
        )
        request.add_header("content-type", "application/json")
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as error:
            try:
                detail = json.loads(error.read()).get("error", {})
            except Exception:
                detail = {}
            raise IdentraxError(
                error.code,
                detail.get("code", "internal"),
                detail.get("message", "request failed"),
            ) from None

    def _token_value(self) -> str:
        if self._token and time.time() < self._expires_at - 60:
            return self._token
        response = self._raw(
            "POST", "/v2/org/oauth/token", {"key_id": self.key_id, "secret": self.secret}
        )
        self._token = response["access_token"]
        self._expires_at = time.time() + response.get("expires_in", 3600)
        return self._token

    def request(self, method: str, path: str, body: Any = None, idempotency_key: Optional[str] = None) -> Any:
        headers = {"authorization": f"Bearer {self._token_value()}"}
        if idempotency_key:
            headers["x-idempotency-key"] = idempotency_key
        return self._raw(method, path, body, headers)

    # ---- API surface (mirrors the SDK shape everywhere) ------------------------

    def create_verification(self, subject_nin: str, scopes: list, purpose: str, min_assurance: int = 1) -> Any:
        return self.request("POST", "/v2/org/verifications", {
            "subject_nin": subject_nin, "scopes": scopes,
            "purpose": purpose, "min_assurance": min_assurance,
        })

    def get_verification(self, verification_id: str) -> Any:
        return self.request("GET", f"/v2/org/verifications/{verification_id}")

    def get_proof(self, token: str) -> Any:
        return self.request("GET", f"/v2/org/proofs/{token}")

    def resolve(self, subject_nin: str, scopes: list, hints: Optional[dict] = None) -> Any:
        return self.request("POST", "/v2/org/resolve", {
            "subject_nin": subject_nin, "scopes": scopes, "hints": hints or {},
        })

    def run_screening(self, subject_ref: str, kinds: list) -> Any:
        return self.request("POST", "/v2/org/screening", {"subject_ref": subject_ref, "kinds": kinds})

    def verify_business(self, rc_number: str) -> Any:
        return self.request("POST", "/v2/org/business-verifications", {"rc_number": rc_number})

    def query_risk(self, fingerprint_hash: str) -> Any:
        return self.request("POST", "/v2/org/risk/query", {"fingerprint_hash": fingerprint_hash})

    def emit_risk_signal(self, fingerprint_hash: str, kind: str, weight: float) -> Any:
        return self.request("POST", "/v2/org/risk/signals", {
            "fingerprint_hash": fingerprint_hash, "kind": kind, "weight": weight,
        })

    def compliance_posture(self) -> Any:
        return self.request("GET", "/v2/org/compliance/posture")

    def export_audit(self, fmt: str = "nimc") -> Any:
        return self.request("GET", f"/v2/org/audit/export?format={fmt}")
