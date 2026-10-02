"""Explicit local startup configuration; secret material never appears in configuration JSON."""

import ipaddress
import os
import stat
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator

from least_privilege_agent.contracts.base import Identifier, StrictModel
from least_privilege_agent.contracts.serialization import parse_wire

from .auth import Credentials, ServiceKey
from .database import Database
from .engine import Engine
from .service import create_app


class Settings(StrictModel):
    database_path: Path
    gateway_key_path: Path | None = None
    metadata_key_path: Path | None = None
    admin_key_path: Path | None = None
    cursor_key_path: Path
    issuer: str = Field(min_length=1, max_length=256)
    gateway_key_id: Identifier | None = None
    metadata_key_id: Identifier | None = None
    admin_key_id: Identifier | None = None
    listener_plane: Literal["combined", "execution", "control"] = "combined"
    host: str = "127.0.0.1"
    port: int = Field(default=8082, ge=1, le=65535)

    @field_validator(
        "database_path",
        "gateway_key_path",
        "metadata_key_path",
        "admin_key_path",
        "cursor_key_path",
    )
    @classmethod
    def absolute_path(cls, value):
        if value is not None and not value.is_absolute():
            raise ValueError("runtime file paths must be absolute")
        return value

    @model_validator(mode="after")
    def keys_match_listener(self):
        required = {
            "combined": {"gateway", "metadata", "admin"},
            "execution": {"gateway"},
            "control": {"metadata", "admin"},
        }[self.listener_plane]
        for purpose in ("gateway", "metadata", "admin"):
            path, key_id = getattr(self, purpose + "_key_path"), getattr(self, purpose + "_key_id")
            if purpose in required:
                if path is None or key_id is None:
                    raise ValueError("listener requires its service key and identifier")
            elif path is not None or key_id is not None:
                raise ValueError("listener must not receive unrelated service keys")
        return self

    @field_validator("host")
    @classmethod
    def literal_ip(cls, value):
        ipaddress.ip_address(value)
        return value


def read_secret(path: Path) -> bytes:
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or not 32 <= info.st_size <= 4096
        ):
            raise ValueError("secret must be an owner-only regular file containing 32-4096 bytes")
        return stream.read(4097)


def load_runtime(config_path: Path):
    if not config_path.is_absolute():
        raise ValueError("startup requires an absolute configuration path")
    settings = parse_wire(Settings, config_path.read_bytes())
    keys = {
        purpose: ServiceKey(getattr(settings, purpose + "_key_id"), read_secret(path))
        for purpose in ("gateway", "metadata", "admin")
        if (path := getattr(settings, purpose + "_key_path")) is not None
    }
    cursor_secret = read_secret(settings.cursor_key_path)
    if len({*(key.secret for key in keys.values()), cursor_secret}) != len(keys) + 1:
        raise ValueError("all configured runtime secrets must be distinct")
    credentials = Credentials(
        issuer=settings.issuer,
        gateway=keys.get("gateway"),
        metadata=keys.get("metadata"),
        admin=keys.get("admin"),
    )
    database = Database(settings.database_path)
    database.initialize()
    return create_app(
        Engine(database, cursor_key=cursor_secret),
        credentials,
        listener_plane=settings.listener_plane,
    ), settings
