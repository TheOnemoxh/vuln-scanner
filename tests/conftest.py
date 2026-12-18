from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import uvicorn

from webprobe.browser import browser_available
from webprobe.crawler.html import CrawlResult
from webprobe.detectors.base import ScanContext, ScanOptions
from webprobe.http import ScanClient
from webprobe.scope import Scope

FIXTURES = Path(__file__).parent / "fixtures"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="session")
def vulnlab() -> Iterator[str]:
    """Run Vulnlab in a background thread for the whole test session."""
    from lab.vulnlab.app import app

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            httpx.get(base + "/", timeout=1)
            break
        except httpx.HTTPError:
            time.sleep(0.05)
    yield base
    server.should_exit = True
    thread.join(timeout=5)


def chromium_ready() -> bool:
    if not browser_available():
        return False
    path = os.environ.get("WEBPROBE_CHROMIUM")
    if path:
        return Path(path).exists()
    return os.environ.get("WEBPROBE_BROWSER_TESTS") == "1"


requires_browser = pytest.mark.skipif(not chromium_ready(), reason="Chromium not available")


def make_scope(**overrides: object) -> Scope:
    base = {"rate_limit": 1000.0, "concurrency": 8, "timeout": 5.0}
    return Scope.model_validate(base | overrides)


def make_ctx(
    transport: httpx.AsyncBaseTransport | None = None,
    crawl: CrawlResult | None = None,
    **options: object,
) -> ScanContext:
    client = ScanClient(make_scope(), transport=transport)
    return ScanContext(client=client, crawl=crawl or CrawlResult(), options=ScanOptions(**options))  # type: ignore[arg-type]
