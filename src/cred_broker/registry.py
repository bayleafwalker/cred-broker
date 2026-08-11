from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from .models import RepositoryRecord, ResolvedRepository


class RepositoryResolutionError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code


_SCP_REMOTE = re.compile(r"^(?P<user>[^@/:]+)@(?P<host>[^:]+):(?P<path>.+)$")
_ALIAS_REMOTE = re.compile(r"^(?P<host>[^/:]+):(?P<path>.+)$")


def _trusted_git_environment() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    # Canonical resolution needs only repository-local configuration. Ignoring
    # system/global config also prevents caller-controlled include and rewrite
    # behavior from changing the observed origin.
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    return environment


def normalize_remote(remote: str) -> tuple[str, str]:
    """Return a case-insensitive host/path key without credentials or suffix."""

    value = remote.strip()
    match = _SCP_REMOTE.match(value)
    if match:
        host = match.group("host").lower()
        path = match.group("path")
    else:
        alias_match = _ALIAS_REMOTE.match(value)
        if alias_match and "://" not in value:
            host = alias_match.group("host").lower()
            path = alias_match.group("path")
            normalized_path = path.strip("/")
            if normalized_path.endswith(".git"):
                normalized_path = normalized_path[:-4]
            if len(normalized_path.split("/")) != 2:
                raise RepositoryResolutionError("invalid-repository-path")
            return host, normalized_path.casefold()
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https", "ssh", "git"} or not parsed.hostname:
            raise RepositoryResolutionError("unsupported-remote")
        host = parsed.hostname.lower()
        path = parsed.path
    normalized_path = path.strip("/")
    if normalized_path.endswith(".git"):
        normalized_path = normalized_path[:-4]
    if len(normalized_path.split("/")) != 2:
        raise RepositoryResolutionError("invalid-repository-path")
    return host, normalized_path.casefold()


class RepositoryRegistry:
    def __init__(self, records: list[RepositoryRecord]) -> None:
        self._by_id: dict[str, RepositoryRecord] = {}
        self._by_locator: dict[str, RepositoryRecord] = {}
        self._by_remote: dict[tuple[str, str], RepositoryRecord] = {}
        self._by_root: dict[Path, RepositoryRecord] = {}
        for record in records:
            if record.repository_id in self._by_id:
                raise ValueError(f"duplicate repository id: {record.repository_id}")
            locator_key = record.locator.casefold()
            if locator_key in self._by_locator:
                raise ValueError(f"duplicate repository locator: {record.locator}")
            self._by_id[record.repository_id] = record
            self._by_locator[locator_key] = record
            for remote in record.remote_urls:
                key = normalize_remote(remote)
                existing = self._by_remote.get(key)
                if existing and existing.repository_id != record.repository_id:
                    raise ValueError(f"remote registered to two repositories: {remote}")
                self._by_remote[key] = record
            for root in record.local_roots:
                path = Path(root).resolve(strict=False)
                existing = self._by_root.get(path)
                if existing and existing.repository_id != record.repository_id:
                    raise ValueError(f"local root registered twice: {path}")
                self._by_root[path] = record

    def resolve(self, *, repository: str | None, cwd: str | None) -> ResolvedRepository:
        if repository and cwd:
            explicit = self.resolve_locator(repository)
            local = self.resolve_cwd(cwd)
            if explicit.record.repository_id != local.record.repository_id:
                raise RepositoryResolutionError("repository-context-mismatch")
            return local
        if repository:
            return self.resolve_locator(repository)
        if cwd:
            return self.resolve_cwd(cwd)
        raise RepositoryResolutionError("repository-required")

    def resolve_locator(self, locator: str) -> ResolvedRepository:
        record = self._by_locator.get(locator.casefold())
        if record is None:
            try:
                record = self._by_remote.get(normalize_remote(locator))
            except RepositoryResolutionError:
                record = None
        if record is None:
            raise RepositoryResolutionError("repository-unregistered")
        return ResolvedRepository(record=record, source="explicit")

    def resolve_cwd(self, cwd: str) -> ResolvedRepository:
        try:
            real_cwd = Path(cwd).resolve(strict=True)
        except (FileNotFoundError, RuntimeError) as exc:
            raise RepositoryResolutionError("cwd-invalid") from exc
        result = subprocess.run(
            ["git", "-C", str(real_cwd), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            text=True,
            env=_trusted_git_environment(),
        )
        if result.returncode != 0:
            raise RepositoryResolutionError("cwd-not-git")
        git_root = Path(result.stdout.strip()).resolve(strict=True)
        bound = self._by_root.get(git_root)
        if bound is None:
            raise RepositoryResolutionError("local-root-unregistered")
        remote_result = subprocess.run(
            ["git", "-C", str(git_root), "remote", "get-url", "origin"],
            check=False,
            capture_output=True,
            text=True,
            env=_trusted_git_environment(),
        )
        if remote_result.returncode != 0:
            raise RepositoryResolutionError("origin-missing")
        try:
            remote_record = self._by_remote.get(normalize_remote(remote_result.stdout.strip()))
        except RepositoryResolutionError as exc:
            raise RepositoryResolutionError("origin-drift") from exc
        if remote_record is None or remote_record.repository_id != bound.repository_id:
            raise RepositoryResolutionError("origin-drift")
        return ResolvedRepository(record=bound, source="cwd", git_root=str(git_root))
