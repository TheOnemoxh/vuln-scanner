"""Readers for dependency lockfiles. Each returns the exact versions that get installed."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from webprobe.models import PackageRef
from webprobe.sca.versions import normalize_name

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}


def _line_index(text: str) -> Callable[[str], int | None]:
    lines = text.splitlines()

    def find(needle: str) -> int | None:
        for number, line in enumerate(lines, start=1):
            if needle in line:
                return number
        return None

    return find


def read_package_lock(path: Path) -> list[PackageRef]:
    text = path.read_text()
    data = json.loads(text)
    find = _line_index(text)
    root = data.get("packages", {}).get("", {})
    direct = {
        *root.get("dependencies", {}),
        *root.get("devDependencies", {}),
        *root.get("optionalDependencies", {}),
    }
    packages: list[PackageRef] = []
    if "packages" in data:  # lockfileVersion 2 and 3
        for key, meta in data["packages"].items():
            if not key or meta.get("link") or "version" not in meta:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            packages.append(
                PackageRef(
                    ecosystem="npm",
                    name=name,
                    version=meta["version"],
                    source=str(path),
                    line=find(f'"{key}"'),
                    direct=key == f"node_modules/{name}" and name in direct,
                )
            )
        return packages

    def walk(deps: dict[str, Any], top: bool) -> None:  # lockfileVersion 1
        for name, meta in deps.items():
            if "version" in meta and not str(meta["version"]).startswith(("file:", "git")):
                packages.append(
                    PackageRef(
                        ecosystem="npm",
                        name=name,
                        version=meta["version"],
                        source=str(path),
                        line=find(f'"{name}"'),
                        direct=top,
                    )
                )
            walk(meta.get("dependencies", {}), False)

    walk(data.get("dependencies", {}), True)
    return packages


_YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def read_yarn_lock(path: Path) -> list[PackageRef]:
    packages: list[PackageRef] = []
    names: list[str] = []
    header_line = 0
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith((" ", "\t")) and line.rstrip().endswith(":"):
            specs = line.rstrip()[:-1].split(",")
            names = sorted({_yarn_name(s) for s in specs if s.strip()})
            header_line = number
            continue
        match = _YARN_VERSION.match(line)
        if match and names:
            for name in names:
                if name == "__metadata":
                    continue
                packages.append(
                    PackageRef(
                        ecosystem="npm",
                        name=name,
                        version=match.group(1),
                        source=str(path),
                        line=header_line,
                    )
                )
            names = []
    return packages


_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;#]+)")


def read_requirements(path: Path) -> list[PackageRef]:
    packages: list[PackageRef] = []
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        match = _REQUIREMENT.match(line)
        if match:
            packages.append(
                PackageRef(
                    ecosystem="PyPI",
                    name=normalize_name("PyPI", match.group(1)),
                    version=match.group(3),
                    source=str(path),
                    line=number,
                    direct=True,
                )
            )
    return packages


def read_toml_lock(path: Path) -> list[PackageRef]:
    """poetry.lock and uv.lock share the ``[[package]]`` name/version layout."""
    text = path.read_text()
    data = tomllib.loads(text)
    find = _line_index(text)
    packages: list[PackageRef] = []
    for meta in data.get("package", []):
        source = meta.get("source") or {}
        if isinstance(source, dict) and ({"editable", "virtual"} & source.keys()):
            continue  # the project itself
        if "name" in meta and "version" in meta:
            packages.append(
                PackageRef(
                    ecosystem="PyPI",
                    name=normalize_name("PyPI", meta["name"]),
                    version=str(meta["version"]),
                    source=str(path),
                    line=find(f'name = "{meta["name"]}"'),
                )
            )
    return packages


def read_pipfile_lock(path: Path) -> list[PackageRef]:
    data = json.loads(path.read_text())
    packages: list[PackageRef] = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            version = str(meta.get("version", "")).lstrip("=")
            if version:
                packages.append(
                    PackageRef(
                        ecosystem="PyPI",
                        name=normalize_name("PyPI", name),
                        version=version,
                        source=str(path),
                        direct=True,
                    )
                )
    return packages


READERS: dict[str, Callable[[Path], list[PackageRef]]] = {
    "package-lock.json": read_package_lock,
    "npm-shrinkwrap.json": read_package_lock,
    "yarn.lock": read_yarn_lock,
    "requirements.txt": read_requirements,
    "poetry.lock": read_toml_lock,
    "uv.lock": read_toml_lock,
    "Pipfile.lock": read_pipfile_lock,
}


def discover(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.is_file() and (
            path.name in READERS or re.fullmatch(r"requirements[\w.-]*\.txt", path.name)
        ):
            yield path


def read(path: Path) -> list[PackageRef]:
    reader = READERS.get(path.name)
    if reader is None and re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        reader = read_requirements
    if reader is None:
        raise ValueError(f"unsupported lockfile: {path.name}")
    return reader(path)
