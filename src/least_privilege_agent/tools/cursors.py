"""Authenticated continuation pointers bound to query, authority, and exact selection."""

import base64
import hashlib
import hmac

from least_privilege_agent.contracts.serialization import canonical_bytes, decode_json, digest


class InvalidCursor(ValueError):
    pass


class Cursors:
    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("cursor key must contain at least 32 runtime-provided bytes")
        self.key = key

    @staticmethod
    def binding(proposal):
        action = proposal.action.model_dump(mode="json")
        action["parameters"]["cursor"] = None
        return digest(
            {
                "schema_version": 1,
                "action": action,
                "authority": proposal.authority.model_dump(mode="json"),
                "constraints": proposal.constraints.model_dump(mode="json"),
                "preconditions": [
                    p.model_dump(mode="json")
                    for p in sorted(
                        proposal.preconditions,
                        key=lambda p: p.resource,
                    )
                ],
            }
        )

    def encode(self, proposal, last):
        payload = canonical_bytes({"binding": self.binding(proposal), "last": last})
        signature = hmac.digest(self.key, payload, hashlib.sha256)
        return base64.urlsafe_b64encode(payload + signature).decode().rstrip("=")

    def decode(self, proposal, token):
        try:
            if len(token) > 512:
                raise InvalidCursor("invalid cursor")
            raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
            payload, signature = raw[:-32], raw[-32:]
            if not hmac.compare_digest(hmac.digest(self.key, payload, hashlib.sha256), signature):
                raise InvalidCursor("invalid cursor")
            value = decode_json(payload)
            if not isinstance(value, dict) or set(value) != {"binding", "last"}:
                raise InvalidCursor("invalid cursor")
            if value["binding"] != self.binding(proposal) or not isinstance(value["last"], str):
                raise InvalidCursor("invalid cursor")
            selected = {s.resource for s in proposal.constraints.resources}
            if value["last"] not in selected or value["last"].startswith("collection:"):
                raise InvalidCursor("invalid cursor")
            return value["last"]
        except (ValueError, TypeError, KeyError) as exc:
            raise InvalidCursor("invalid cursor") from exc
