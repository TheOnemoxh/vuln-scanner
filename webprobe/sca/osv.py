"""Vulnerability lookups against OSV.dev, online through its API or offline from its dumps."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import tempfile
import threading
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol

import httpx

from webprobe import __version__
from webprobe.models import PackageRef
from webprobe.sca.versions import is_affected, normalize_name

API = "https://api.osv.dev/v1"
DUMPS = "https://osv-vulnerabilities.storage.googleapis.com"
BATCH = 1000
MAX_PAGES = 20  # next_page_token rounds per package, a guard against a server loop
USER_AGENT = f"webprobe/{__version__}"


class VulnerabilitySource(Protocol):
    async def lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        """Return the full OSV records affecting each package, in the same order."""
        ...


class OsvApi:
    def __init__(self, client: httpx.AsyncClient | None = None, base_url: str = API) -> None:
        self._own = client is None
        self.client = client or httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT})
        self.base_url = base_url.rstrip("/")
        self._details: dict[str, dict[str, Any]] = {}
        self._semaphore = asyncio.Semaphore(8)

    async def aclose(self) -> None:
        if self._own:
            await self.client.aclose()

    async def _query_ids(self, packages: list[PackageRef]) -> list[list[str]]:
        """IDs of the advisories for each package. OSV pages long answers with
        ``next_page_token``; those packages are asked again until every page is read."""
        ids: list[list[str]] = [[] for _ in packages]
        pending: dict[int, str | None] = dict.fromkeys(range(len(packages)))
        for _ in range(MAX_PAGES):
            if not pending:
                break
            order = list(pending)
            next_round: dict[int, str | None] = {}
            for start in range(0, len(order), BATCH):
                chunk = order[start : start + BATCH]
                queries = []
                for index in chunk:
                    package = packages[index]
                    query: dict[str, Any] = {
                        "package": {"name": package.name, "ecosystem": package.ecosystem},
                        "version": package.version,
                    }
                    if pending[index]:
                        query["page_token"] = pending[index]
                    queries.append(query)
                response = await self.client.post(
                    f"{self.base_url}/querybatch", json={"queries": queries}
                )
                response.raise_for_status()
                results = response.json().get("results", [])
                for index, result in zip(chunk, results, strict=False):
                    result = result or {}
                    ids[index] += [v["id"] for v in result.get("vulns", [])]
                    if token := result.get("next_page_token"):
                        next_round[index] = token
            pending = next_round
        return ids

    async def _detail(self, vuln_id: str) -> dict[str, Any]:
        if vuln_id not in self._details:
            async with self._semaphore:
                response = await self.client.get(f"{self.base_url}/vulns/{vuln_id}")
                response.raise_for_status()
                self._details[vuln_id] = response.json()
        return self._details[vuln_id]

    async def lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        if not packages:
            return []
        ids = await self._query_ids(packages)
        unique = sorted({i for group in ids for i in group})
        details = await asyncio.gather(*(self._detail(i) for i in unique))
        by_id = dict(zip(unique, details, strict=True))
        return [[by_id[i] for i in group] for group in ids]


class OfflineDb:
    """SQLite index of OSV dumps, for scans without network access to OSV."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS vulns (id TEXT PRIMARY KEY, record TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS affected (
        ecosystem TEXT NOT NULL, name TEXT NOT NULL, vuln_id TEXT NOT NULL,
        PRIMARY KEY (ecosystem, name, vuln_id)
    );
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        # Lookups run in a worker thread so they do not block the event loop; the lock keeps
        # the connection to one thread at a time.
        self.db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(self.SCHEMA)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> OfflineDb:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def import_records(self, ecosystem: str, records: Iterable[dict[str, Any]]) -> int:
        count = 0
        vulns: list[tuple[str, str]] = []
        affected_rows: list[tuple[str, str, str]] = []

        def flush() -> None:
            self.db.executemany("INSERT OR REPLACE INTO vulns (id, record) VALUES (?, ?)", vulns)
            self.db.executemany("INSERT OR IGNORE INTO affected VALUES (?, ?, ?)", affected_rows)
            vulns.clear()
            affected_rows.clear()

        with self._lock, self.db:
            for record in records:
                if record.get("withdrawn"):
                    continue
                vulns.append((record["id"], json.dumps(record)))
                for affected in record.get("affected", []):
                    package = affected.get("package") or {}
                    if package.get("ecosystem", "").split(":")[0] != ecosystem:
                        continue
                    name = normalize_name(ecosystem, package["name"])
                    affected_rows.append((ecosystem, name, record["id"]))
                count += 1
                if len(vulns) >= 2000:
                    flush()
            flush()
            self.db.execute(
                "INSERT OR REPLACE INTO meta VALUES (?, datetime('now'))", (f"synced:{ecosystem}",)
            )
        return count

    def import_zip(self, ecosystem: str, source: Path | bytes) -> int:
        """Import an OSV ``all.zip`` dump, read one record at a time."""
        handle = io.BytesIO(source) if isinstance(source, bytes) else source

        def records() -> Iterable[dict[str, Any]]:
            with zipfile.ZipFile(handle) as archive:
                for name in archive.namelist():
                    if name.endswith(".json"):
                        yield json.loads(archive.read(name))

        return self.import_records(ecosystem, records())

    async def sync(self, ecosystem: str, client: httpx.AsyncClient | None = None) -> int:
        """Download a dump to a temporary file (it can be hundreds of MB) and import it."""
        own = client is None
        client = client or httpx.AsyncClient(timeout=300, headers={"User-Agent": USER_AGENT})
        try:
            with tempfile.TemporaryDirectory(prefix="webprobe-osv-") as tmp:
                path = Path(tmp) / "all.zip"
                async with client.stream("GET", f"{DUMPS}/{ecosystem}/all.zip") as response:
                    response.raise_for_status()
                    with path.open("wb") as out:
                        async for chunk in response.aiter_bytes(1 << 20):
                            out.write(chunk)
                return await asyncio.to_thread(self.import_zip, ecosystem, path)
        finally:
            if own:
                await client.aclose()

    def synced(self) -> dict[str, str]:
        with self._lock:
            rows = self.db.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'synced:%'"
            ).fetchall()
        return {key.split(":", 1)[1]: value for key, value in rows}

    async def lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        return await asyncio.to_thread(self._lookup, packages)

    def _lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        results: list[list[dict[str, Any]]] = []
        for package in packages:
            name = normalize_name(package.ecosystem, package.name)
            with self._lock:
                rows = self.db.execute(
                    "SELECT v.record FROM affected a JOIN vulns v ON v.id = a.vuln_id "
                    "WHERE a.ecosystem = ? AND a.name = ?",
                    (package.ecosystem, name),
                ).fetchall()
            matches = []
            for (raw,) in rows:
                record = json.loads(raw)
                for affected in record.get("affected", []):
                    pkg = affected.get("package") or {}
                    if normalize_name(package.ecosystem, pkg.get("name", "")) != name:
                        continue
                    if is_affected(package.ecosystem, package.version, affected):
                        matches.append(record)
                        break
            results.append(matches)
        return results
