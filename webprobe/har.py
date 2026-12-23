"""Record the scanner's HTTP traffic as a HAR 1.2 file, so a scan can be audited later.

Secrets are masked with the same rules as the findings (see :mod:`webprobe.redact`).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from webprobe import __version__
from webprobe.http import Response
from webprobe.redact import redact_body, redact_headers, redact_text

MAX_TEXT = 20_000


def _pairs(items: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": name, "value": value} for name, value in items]


class HarRecorder:
    """Observer for :class:`webprobe.http.ScanClient` that keeps one HAR entry per response."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def observe(self, response: Response) -> None:
        request_headers = redact_headers(list(response.request_headers.multi_items()))
        response_headers = redact_headers(response.header_list())
        request: dict[str, Any] = {
            "method": response.request_method,
            "url": response.url,
            "httpVersion": "HTTP/1.1",
            "headers": _pairs(request_headers),
            "queryString": _pairs(parse_qsl(urlsplit(response.url).query)),
            "cookies": [],
            "headersSize": -1,
            "bodySize": len(response.request_body or ""),
        }
        if response.request_body:
            request["postData"] = {
                "mimeType": response.request_headers.get("content-type", ""),
                "text": redact_body(response.request_body),
            }
        self.entries.append(
            {
                "startedDateTime": datetime.fromtimestamp(response.started, UTC).isoformat(),
                "time": round(response.elapsed * 1000, 1),
                "request": request,
                "response": {
                    "status": response.status,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "headers": _pairs(response_headers),
                    "cookies": [],
                    "content": {
                        "size": len(response.text),
                        "mimeType": response.content_type,
                        "text": redact_text(response.text[:MAX_TEXT]),
                    },
                    "redirectURL": response.headers.get("location", ""),
                    "headersSize": -1,
                    "bodySize": len(response.text),
                },
                "cache": {},
                "timings": {"send": 0, "wait": round(response.elapsed * 1000, 1), "receive": 0},
            }
        )

    def har(self) -> dict[str, Any]:
        return {
            "log": {
                "version": "1.2",
                "creator": {"name": "webprobe", "version": __version__},
                "entries": self.entries,
            }
        }

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.har(), indent=1), encoding="utf-8")
        return path
