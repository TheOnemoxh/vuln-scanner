"""Scope enforcement: the scanner only talks to hosts it has been allowed to test.

Rules:
- Loopback, private and link-local addresses, single-label host names (Docker service
  names such as ``juice-shop``) and reserved test domains are always allowed.
- Any other host must be listed in the scope file *and* the operator must pass
  ``--i-have-permission``. There is no way to scan a public host by accident.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator

LOCAL_SUFFIXES = (".localhost", ".local", ".test", ".internal", ".lan", ".home.arpa", ".example")
DEFAULT_EXCLUDES = [r"/logout", r"/log-out", r"/signout", r"/sign-out", r"/delete", r"/socket\.io/"]


class OutOfScopeError(Exception):
    """Raised before any request leaves the scanner for a host that is not allowed."""


class LoginConfig(BaseModel):
    """Log in once before scanning and reuse the token or cookies it returns."""

    url: str
    method: str = "POST"
    json_body: dict[str, Any] | None = None
    form: dict[str, str] | None = None
    token_path: str | None = None  # dotted path into the JSON response, e.g. authentication.token
    header: str = "Authorization"
    prefix: str = "Bearer "


class AuthConfig(BaseModel):
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    login: LoginConfig | None = None


class Scope(BaseModel):
    allowed_hosts: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    seeds: list[str] = Field(default_factory=list)
    max_requests: int = 5000
    rate_limit: float = 10.0
    max_depth: int = 3
    max_pages: int = 150
    concurrency: int = 8
    timeout: float = 15.0
    auth: AuthConfig = Field(default_factory=AuthConfig)
    permission_acknowledged: bool = False

    @field_validator("exclude_paths")
    @classmethod
    def _valid_regexes(cls, value: list[str]) -> list[str]:
        for pattern in value:
            re.compile(pattern)
        return value

    @classmethod
    def load(cls, path: Path | None) -> Scope:
        if path is None:
            return cls()
        data = yaml.safe_load(path.read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a mapping at the top level")
        return cls.model_validate(data)


def is_local_host(host: str) -> bool:
    host = host.strip("[]").lower().rstrip(".")
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return ip.is_loopback or ip.is_private or ip.is_link_local
    if host == "localhost" or "." not in host:
        return True
    return host.endswith(LOCAL_SUFFIXES)


class ScopeGuard:
    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._excludes = [re.compile(p, re.IGNORECASE) for p in scope.exclude_paths]
        self._cache: dict[str, bool] = {}

    def _host_allowed(self, netloc: str, host: str) -> bool:
        if is_local_host(host):
            return True
        listed = any(
            fnmatch.fnmatch(host, pattern.lower()) or fnmatch.fnmatch(netloc, pattern.lower())
            for pattern in self.scope.allowed_hosts
        )
        return listed and self.scope.permission_acknowledged

    def explain(self, url: str) -> str | None:
        """Return why ``url`` is out of scope, or None if it may be requested."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return f"unsupported scheme {parts.scheme!r}"
        host = (parts.hostname or "").lower()
        netloc = parts.netloc.lower()
        allowed = self._cache.get(netloc)
        if allowed is None:
            allowed = self._host_allowed(netloc, host)
            self._cache[netloc] = allowed
        if not allowed:
            listed = any(
                fnmatch.fnmatch(host, p.lower()) or fnmatch.fnmatch(netloc, p.lower())
                for p in self.scope.allowed_hosts
            )
            if listed:
                return (
                    f"{host} is in the scope file but --i-have-permission was not given; "
                    "only scan systems you own or are authorized to test"
                )
            return (
                f"{host} is not a local address and is not listed in allowed_hosts; "
                "add it to a scope file and pass --i-have-permission if you are authorized"
            )
        return None

    def check(self, url: str) -> None:
        reason = self.explain(url)
        if reason:
            raise OutOfScopeError(reason)

    def in_scope(self, url: str) -> bool:
        return self.explain(url) is None

    def excluded(self, url: str) -> bool:
        path = urlsplit(url).path or "/"
        return any(p.search(path) for p in self._excludes)
