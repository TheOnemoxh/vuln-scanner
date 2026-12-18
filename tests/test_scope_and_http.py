from __future__ import annotations

import time

import httpx
import pytest
import respx

from tests.conftest import make_scope
from webprobe.http import BudgetExceededError, ScanClient, TokenBucket, excerpt
from webprobe.scope import OutOfScopeError, Scope, ScopeGuard, is_local_host


@pytest.mark.parametrize(
    ("host", "local"),
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("10.0.4.2", True),
        ("192.168.1.10", True),
        ("[::1]", True),
        ("juice-shop", True),  # docker service name
        ("app.test", True),
        ("shop.internal", True),
        ("example.com", False),
        ("8.8.8.8", False),
        ("evil.localhost.attacker.com", False),
    ],
)
def test_local_hosts(host: str, local: bool) -> None:
    assert is_local_host(host) is local


def test_public_host_is_refused_without_scope_file() -> None:
    guard = ScopeGuard(Scope())
    with pytest.raises(OutOfScopeError, match="not listed"):
        guard.check("https://example.com/")


def test_listed_host_still_needs_permission_flag() -> None:
    scope = Scope(allowed_hosts=["staging.example.com"])
    assert "--i-have-permission" in (
        ScopeGuard(scope).explain("https://staging.example.com/") or ""
    )
    allowed = scope.model_copy(update={"permission_acknowledged": True})
    assert ScopeGuard(allowed).in_scope("https://staging.example.com/login")
    assert not ScopeGuard(allowed).in_scope("https://prod.example.com/")


def test_wildcards_and_schemes() -> None:
    guard = ScopeGuard(Scope(allowed_hosts=["*.lab.example.com"], permission_acknowledged=True))
    assert guard.in_scope("https://a.lab.example.com/")
    assert not guard.in_scope("ftp://localhost/")


def test_excluded_paths() -> None:
    guard = ScopeGuard(Scope())
    assert guard.excluded("http://localhost/account/logout")
    assert guard.excluded("http://localhost/socket.io/?EIO=4")
    assert not guard.excluded("http://localhost/login")


def test_scope_file_loading(tmp_path) -> None:
    path = tmp_path / "scope.yml"
    path.write_text("allowed_hosts: [a.example.com]\nrate_limit: 3\nseeds: [/#/login]\n")
    scope = Scope.load(path)
    assert scope.rate_limit == 3
    assert scope.seeds == ["/#/login"]
    path.write_text("- not a mapping\n")
    with pytest.raises(ValueError):
        Scope.load(path)


async def test_token_bucket_limits_rate() -> None:
    bucket = TokenBucket(rate=50, burst=1)
    started = time.monotonic()
    for _ in range(6):
        await bucket.acquire()
    assert time.monotonic() - started >= 0.08


def test_token_bucket_rejects_bad_rate() -> None:
    with pytest.raises(ValueError):
        TokenBucket(0)


@respx.mock
async def test_client_blocks_out_of_scope_before_sending() -> None:
    route = respx.get("https://example.com/").mock(return_value=httpx.Response(200))
    async with ScanClient(make_scope()) as client:
        with pytest.raises(OutOfScopeError):
            await client.request("GET", "https://example.com/")
    assert not route.called


@respx.mock
async def test_client_budget_and_observers() -> None:
    respx.get("http://localhost/").mock(return_value=httpx.Response(200, text="hi"))
    seen = []
    async with ScanClient(make_scope(max_requests=2)) as client:
        client.observers.append(lambda r: seen.append(r.status))
        await client.request("GET", "http://localhost/")
        await client.request("GET", "http://localhost/")
        with pytest.raises(BudgetExceededError):
            await client.request("GET", "http://localhost/")
    assert seen == [200, 200]


@respx.mock
async def test_redirects_are_only_followed_in_scope() -> None:
    respx.get("http://localhost/a").mock(
        return_value=httpx.Response(302, headers={"Location": "http://localhost/b"})
    )
    respx.get("http://localhost/b").mock(return_value=httpx.Response(200, text="b"))
    respx.get("http://localhost/out").mock(
        return_value=httpx.Response(302, headers={"Location": "https://example.com/"})
    )
    async with ScanClient(make_scope()) as client:
        assert (
            await client.request("GET", "http://localhost/a", follow_redirects=True)
        ).text == "b"
        assert (
            await client.request("GET", "http://localhost/out", follow_redirects=True)
        ).status == 302


@respx.mock
async def test_transport_errors_are_retried_once() -> None:
    route = respx.get("http://localhost/flaky").mock(
        side_effect=[httpx.ConnectError("boom"), httpx.Response(200, text="ok")]
    )
    async with ScanClient(make_scope()) as client:
        response = await client.request("GET", "http://localhost/flaky")
        assert response.text == "ok"
        assert client.errors == 1
    assert route.call_count == 2


@respx.mock
async def test_auth_headers_are_sent() -> None:
    route = respx.get("http://localhost/").mock(return_value=httpx.Response(200))
    scope = make_scope(auth={"headers": {"Authorization": "Bearer t"}, "cookies": {"s": "1"}})
    async with ScanClient(scope) as client:
        await client.request("GET", "http://localhost/")
    request = route.calls.last.request
    assert request.headers["authorization"] == "Bearer t"
    assert "s=1" in request.headers["cookie"]
    assert request.headers["user-agent"].startswith("webprobe/")


def test_excerpt() -> None:
    text = "a" * 1000 + "NEEDLE" + "b" * 1000
    out = excerpt(text, "NEEDLE", width=20)
    assert "NEEDLE" in out and out.startswith("...") and out.endswith("...")
    assert excerpt("short", "missing") == "short"
    assert excerpt("", None) == ""
