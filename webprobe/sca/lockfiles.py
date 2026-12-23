"""Readers for dependency lockfiles. Each returns the exact versions that get installed."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from webprobe.models import PackageRef
from webprobe.sca.versions import normalize_name

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}


# Versions that do not come from a registry, so OSV has nothing to say about them.
LOCAL_VERSION = re.compile(
    r"^(file:|link:|workspace:|portal:|git\+|git:|github:|https?:)|^0\.0\.0-use\.local$"
)


def is_registry_version(version: str) -> bool:
    return not LOCAL_VERSION.search(version)


def _line_index(text: str, pattern: str) -> Callable[[str], int | None]:
    """Map keys to the first line they appear on, indexed once instead of a scan per package.
    ``pattern`` must capture the key in group 1."""
    first: dict[str, int] = {}
    compiled = re.compile(pattern)
    for number, line in enumerate(text.splitlines(), start=1):
        match = compiled.search(line)
        if match:
            first.setdefault(match.group(1), number)
    return first.get


def read_package_lock(path: Path) -> list[PackageRef]:
    text = path.read_text()
    data = json.loads(text)
    find = _line_index(text, r'^\s*"([^"]+)"\s*:\s*\{')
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
            if not is_registry_version(str(meta["version"])) or meta.get("resolved", "").startswith(
                "file:"
            ):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            packages.append(
                PackageRef(
                    ecosystem="npm",
                    name=name,
                    version=meta["version"],
                    source=str(path),
                    line=find(key),
                    direct=key == f"node_modules/{name}" and name in direct,
                )
            )
        return packages

    def walk(deps: dict[str, Any], top: bool) -> None:  # lockfileVersion 1
        for name, meta in deps.items():
            if "version" in meta and is_registry_version(str(meta["version"])):
                packages.append(
                    PackageRef(
                        ecosystem="npm",
                        name=name,
                        version=meta["version"],
                        source=str(path),
                        line=find(name),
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
        if match and names and not is_registry_version(match.group(1)):
            names = []
            continue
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
    find = _line_index(text, r'^name = "([^"]+)"')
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
                    line=find(meta["name"]),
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
    found: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]  # prune, never descend
        for name in filenames:
            if name in READERS or re.fullmatch(r"requirements[\w.-]*\.txt", name):
                found.append(Path(directory) / name)
    yield from sorted(found)


def read(path: Path) -> list[PackageRef]:
    reader = READERS.get(path.name)
    if reader is None and re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        reader = read_requirements
    if reader is None:
        raise ValueError(f"unsupported lockfile: {path.name}")
    return reader(path)
