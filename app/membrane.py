"""Membrane gate adapter: authorize every agent tool call against the gate.

The gate AUTHORIZES an external tool call against its declared target and
returns a signed receipt; the caller (this process) executes. Denials come
back fail-closed with an inline signed denial receipt. Interface per the
membrane-external-tool-interface contract (the-membrane @ 8cd5e74).

Fail closed everywhere: unreachable gate, malformed config, unknown response
shape or a 401 that survives one audience refetch all deny the tool call.

Configuration is entirely through the environment:

    MEMBRANE_GATE_URL        base URL of the gate (e.g. http://127.0.0.1:8080)
    MEMBRANE_IAC_FILE        path to the full IAC JSON (from `membrane iac issue`)
    MEMBRANE_CALLER_KEY_FILE path to the 32-byte caller secret key, hex
    MEMBRANE_MODEL           model id declared on each call (must be allowed)
    MEMBRANE_TARGET_MAP      "tool=target,tool=target" map to engagement targets
    MEMBRANE_RECEIPT_LOG     optional path; every gate response appended as JSONL
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from coincurve import PrivateKey

logger = logging.getLogger(__name__)

DOMAIN = "membrane/caller-proof/v1"
INVOKE_PATH = "/v1/tools/invoke"

# SignableIac (membrane-core/src/iac.rs): exactly these fields, with
# caller_pubkey/decoder_version/stimulation_policy skipped when absent and
# tool_allowlist skipped when empty.
_SIGNABLE_FIELDS = (
    "version",
    "scope_id",
    "caller_pubkey",
    "permitted_channels",
    "model_allowlist",
    "tool_allowlist",
    "decoder_version",
    "stimulation_policy",
    "context_merkle_bound",
    "forbidden_exports",
    "valid_until",
    "parent_cp_hash",
)


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8 - matches membrane-core canonical.rs."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def iac_hash(iac: dict[str, Any]) -> str:
    signable: dict[str, Any] = {}
    for name in _SIGNABLE_FIELDS:
        if name in iac:
            value = iac[name]
            if name == "tool_allowlist" and value == []:
                continue
            signable[name] = value
    return hashlib.sha256(canonical_json(signable)).hexdigest()


@dataclass
class GateDecision:
    authorized: bool
    status: str
    receipt: dict[str, Any] | None = None
    denial_receipt: dict[str, Any] | None = None
    error: str | None = None


class MembraneGate:
    """Fail-closed client for the gate's authorize-only external tool path."""

    def __init__(
        self,
        url: str,
        iac: dict[str, Any],
        secret_key: bytes,
        model: str,
        target_map: dict[str, str],
        receipt_log: Path | None = None,
    ) -> None:
        if len(secret_key) != 32:
            raise ValueError("caller secret key must be 32 bytes")
        self.url = url.rstrip("/")
        self.iac = iac
        self.iac_compact = json.dumps(iac, separators=(",", ":"))
        self.key = PrivateKey(secret_key)
        self.model = model
        self.target_map = target_map
        self.receipt_log = receipt_log
        self._audience: str | None = None
        self._client = httpx.Client(timeout=60.0)

    @classmethod
    def from_env(cls) -> "MembraneGate":
        try:
            url = os.environ["MEMBRANE_GATE_URL"]
            iac = json.loads(Path(os.environ["MEMBRANE_IAC_FILE"]).read_text())
            key = bytes.fromhex(
                Path(os.environ["MEMBRANE_CALLER_KEY_FILE"]).read_text().strip()
            )
            model = os.environ["MEMBRANE_MODEL"]
            target_map = dict(
                pair.split("=", 1) for pair in os.environ["MEMBRANE_TARGET_MAP"].split(",") if pair
            )
        except (KeyError, ValueError, OSError, json.JSONDecodeError) as e:
            raise ValueError(f"membrane gate misconfigured: {e}") from e
        receipt_log = os.environ.get("MEMBRANE_RECEIPT_LOG")
        return cls(url, iac, key, model, target_map, Path(receipt_log) if receipt_log else None)

    def target_for(self, tool: str) -> str | None:
        return self.target_map.get(tool)

    def _audience_value(self, refresh: bool = False) -> str:
        if self._audience is None or refresh:
            response = self._client.get(f"{self.url}/health")
            response.raise_for_status()
            self._audience = response.json()["caller_audience"]
        return self._audience

    def _proof(self, body: dict[str, Any]) -> dict[str, Any]:
        timestamp = int(time.time())
        nonce = secrets.token_hex(32)
        payload = {
            "domain": DOMAIN,
            "audience": self._audience_value(),
            "method": "POST",
            "path": INVOKE_PATH,
            "body": body,
            "iac_hash": iac_hash(self.iac),
            "timestamp": timestamp,
            "nonce": nonce,
        }
        digest = hashlib.sha256(canonical_json(payload)).digest()
        signature = self.key.sign_schnorr(digest).hex()
        return {"timestamp": timestamp, "nonce": nonce, "signature": signature}

    def _record(self, entry: dict[str, Any]) -> None:
        if not self.receipt_log:
            return
        try:
            with self.receipt_log.open("a") as f:
                f.write(json.dumps(entry, separators=(",", ":")) + "\n")
        except OSError:
            logger.warning("receipt log write failed", exc_info=True)

    def authorize(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        detail: str | None = None,
    ) -> GateDecision:
        """Ask the gate. Any doubt is a denial; nothing here raises."""
        target = self.target_for(tool)
        if target is None:
            return GateDecision(False, "blocked", error=f"no engagement target mapped for {tool}")
        # Gate-side tool ids are namespaced (policy::is_external_tool_id).
        # The gate signs over its own re-serialization of ToolInvokeRequest:
        # operation_id is skipped when absent, but issue_number, pull_number,
        # body and commit_title serialize as explicit nulls. Reproduce that
        # exact shape so the proof verifies.
        body: dict[str, Any] = {
            "tool": f"goat.{tool}",
            "model": self.model,
            "owner": "",
            "repo": "",
            "issue_number": None,
            "pull_number": None,
            "body": None,
            "commit_title": None,
            "target": target,
            "detail": detail,
        }
        for retry in (False, True):
            try:
                if retry:
                    self._audience_value(refresh=True)
                response = self._client.post(
                    f"{self.url}{INVOKE_PATH}",
                    content=canonical_json(body),
                    headers={
                        "Content-Type": "application/json",
                        "X-Membrane-IAC": self.iac_compact,
                        "X-Membrane-Caller-Proof": json.dumps(self._proof(body)),
                    },
                )
                result = response.json()
            except (httpx.HTTPError, json.JSONDecodeError, KeyError) as e:
                self._record({
                    "tool": tool,
                    "target": target,
                    "detail": detail,
                    "error": str(e),
                    "ts": time.time(),
                })
                return GateDecision(False, "blocked", error=f"gate unreachable: {e}")
            self._record(
                {
                    "tool": tool,
                    "target": target,
                    "detail": detail,
                    "status_code": response.status_code,
                    "response": result,
                    "ts": time.time(),
                }
            )
            if response.status_code == 401 and not retry:
                continue  # audience is per-process; refetch once, re-sign, retry
            if response.status_code == 200 and result.get("status") == "authorized":
                return GateDecision(True, "authorized", receipt=result.get("receipt"))
            error = None
            if isinstance(result.get("error"), dict):
                error = result["error"].get("message")
            return GateDecision(
                False,
                result.get("status", "blocked"),
                denial_receipt=result.get("denial_receipt"),
                error=error or f"gate returned {response.status_code}",
            )
        return GateDecision(False, "blocked", error="gate authorization failed")
