"""Scope enforcement: the scanner only talks to hosts it has been allowed to test.

Rules:
- Loopback, private and link-local addresses, single-label host names (Docker service
  names such as ``juice-shop``) and reserved test domains are always allowed, but a name
  is only accepted if every address it resolves to is itself loopback, private or
  link-local. Numeric host spellings that are not canonical IP addresses (``134744072``,
  ``0x08080808``, ``127.1``) are refused outright, since resolvers turn them into
  arbitrary IPv4 addresses.
- Any other host must be listed in the scope file *and* the operator must pass
  ``--i-have-permission``.

Known limitation: the name is resolved when it is first checked and again by the HTTP
client when it connects, so a DNS server that changes its answer in between (DNS
rebinding) is not caught.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import socket
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

LOCAL_SUFFIXES = (".localhost", ".local", ".test", ".internal", ".lan", ".home.arpa", ".example")
DEFAULT_EXCLUDES = [r"/logout", r"/log-out", r"/signout", r"/sign-out", r"/delete", r"/socket\.io/"]
NUMERIC_HOST = re.compile(r"(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+))*\.?", re.IGNORECASE)
ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# What each scan mode may send. "safe" never changes server state on purpose; "standard"
# also sends POST requests (forms and API calls seen while crawling); "aggressive" also
# replays PUT, PATCH and DELETE requests and must be enabled explicitly.
MODE_METHODS: dict[str, frozenset[str]] = {
    "safe": frozenset({"GET", "HEAD", "OPTIONS"}),
    "standard": frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
    "aggressive": frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}),
}


class OutOfScopeError(Exception):
    """Raised before any request leaves the scanner for a host that is not allowed."""


class LoginConfig(BaseModel):
    """Log in once before scanning and reuse the token or cookies it returns.

    ``url`` may be relative to the scan target (``/rest/user/login``).
    """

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
    required: bool = False  # abort the scan when the login fails instead of scanning anonymously


class Limits(BaseModel):
    """Caps on how much of the site each phase covers. Truncation is reported as a warning."""

    browser_pages: int = Field(40, ge=0, le=1000)
    dom_xss_pages: int = Field(30, ge=0, le=1000)
    scripts: int = Field(60, ge=0, le=1000)
    exposure_pages: int = Field(40, ge=0, le=1000)
    cors_targets: int = Field(10, ge=0, le=1000)
    form_inputs: int = Field(8, ge=0, le=100)


class Scope(BaseModel):
    allowed_hosts: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    exclude_urls: list[str] = Field(default_factory=list)  # regexes on the full URL
    seeds: list[str] = Field(default_factory=list)
    mode: Literal["safe", "standard", "aggressive"] = "standard"
    allow_state_changes: bool = False  # required for mode: aggressive
    max_requests: int = Field(5000, ge=1)
    rate_limit: float = Field(10.0, gt=0, le=1000)
    max_depth: int = Field(3, ge=0, le=50)
    max_pages: int = Field(150, ge=1)
    concurrency: int = Field(8, ge=1, le=64)
    timeout: float = Field(15.0, gt=0, le=600)
    proxy: str | None = None  # e.g. http://127.0.0.1:8080 to inspect traffic in Burp or ZAP
    ca_bundle: str | None = None  # PEM file for internal certificate authorities
    insecure: bool = False  # skip TLS verification (warned about)
    limits: Limits = Field(default_factory=Limits)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    permission_acknowledged: bool = False

    @field_validator("exclude_paths", "exclude_urls")
    @classmethod
    def _valid_regexes(cls, value: list[str]) -> list[str]:
        for pattern in value:
            re.compile(pattern)
        return value

    @model_validator(mode="after")
    def _aggressive_needs_consent(self) -> Scope:
        if self.mode == "aggressive" and not self.allow_state_changes:
            raise ValueError(
                "mode 'aggressive' replays PUT, PATCH and DELETE requests and can change or "
                "delete data; confirm with --allow-state-changes (allow_state_changes: true)"
            )
        return self

    @property
    def allowed_methods(self) -> frozenset[str]:
        return MODE_METHODS[self.mode]

    @classmethod
    def load(cls, path: Path | None, environ: dict[str, str] | None = None) -> Scope:
        """Read a scope file. ``${VAR}`` in any string value is replaced from the environment."""
        if path is None:
            return cls()
        data = yaml.safe_load(path.read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a mapping at the top level")
        return cls.model_validate(expand_env(data, os.environ if environ is None else environ))


def expand_env(value: Any, environ: Mapping[str, str]) -> Any:
    """Replace ``${NAME}`` references, so secrets can come from CI secrets, not the file."""
    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in environ:
                raise ValueError(f"environment variable {name} is referenced but not set")
            return environ[name]

        return ENV_REF.sub(replace, value)
    if isinstance(value, dict):
        return {key: expand_env(item, environ) for key, item in value.items()}
    if isinstance(value, list):
        return [expand_env(item, environ) for item in value]
    return value


Resolver = Callable[[str], list[str]]


def _local_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_private or ip.is_link_local


def system_resolve(host: str) -> list[str]:
    """Every address ``host`` resolves to; empty if it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return [str(info[4][0]) for info in infos]


def is_local_host(host: str, resolve: Resolver | None = system_resolve) -> bool:
    """True for loopback/private/link-local IPs and for local names that resolve only to them.

    ``resolve=None`` skips the DNS check (names are then judged by their spelling alone).
    """
    host = host.strip("[]").lower().rstrip(".")
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        return _local_ip(ip)
    if NUMERIC_HOST.fullmatch(host):
        return False  # 134744072, 0x7f000001, 017700000001, 127.1: not canonical, refuse
    if not (host == "localhost" or "." not in host or host.endswith(LOCAL_SUFFIXES)):
        return False
    if resolve is None:
        return True
    addresses = resolve(host)
    # A name that does not resolve cannot be connected to; one that resolves must stay local.
    return all(_local_ip(ipaddress.ip_address(a.split("%", 1)[0])) for a in addresses)


class ScopeGuard:
    def __init__(self, scope: Scope, resolve: Resolver | None = system_resolve) -> None:
        self.scope = scope
        self.resolve = resolve
        self._excludes = [re.compile(p, re.IGNORECASE) for p in scope.exclude_paths]
        self._url_excludes = [re.compile(p, re.IGNORECASE) for p in scope.exclude_urls]
        self._cache: dict[str, bool] = {}

    def _host_allowed(self, netloc: str, host: str) -> bool:
        if is_local_host(host, self.resolve):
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
        return any(p.search(path) for p in self._excludes) or any(
            p.search(url) for p in self._url_excludes
        )

    def method_allowed(self, method: str) -> bool:
        return method.upper() in self.scope.allowed_methods
