from __future__ import annotations

from cred_broker.adapters import ForgejoAuthorityAdapter, GitHubAuthorityAdapter
from cred_broker.models import Capability, RepositoryRecord
from cred_broker.registry import normalize_remote


def repository(provider: str) -> RepositoryRecord:
    return RepositoryRecord(
        repository_id="repo_a",
        project_id="project_a",
        locator=f"{provider}:owner/repo-a",
        provider=provider,
        owner="owner",
        name="repo-a",
        remote_urls=(f"https://{provider}.invalid/owner/repo-a.git",),
    )


def test_map_001_github_repo_read_is_narrow() -> None:
    authority = GitHubAuthorityAdapter().translate(Capability.REPO_READ, repository("github"))
    assert authority.repositories == ("owner/repo-a",)
    assert dict(authority.permissions) == {"contents": "read"}
    assert not authority.authority_gap


def test_map_002_github_repo_write_is_narrow_and_excludes_workflows() -> None:
    authority = GitHubAuthorityAdapter().translate(Capability.REPO_WRITE, repository("github"))
    assert dict(authority.permissions) == {"contents": "write"}
    assert "workflows" not in authority.permissions


def test_github_pr_manage_does_not_grant_git_write() -> None:
    authority = GitHubAuthorityAdapter().translate(Capability.PR_MANAGE, repository("github"))
    assert dict(authority.permissions) == {"pull_requests": "write", "contents": "read"}


def test_map_003_forgejo_broad_scope_is_reported() -> None:
    authority = ForgejoAuthorityAdapter(15).translate(Capability.PR_MANAGE, repository("forgejo"))
    assert dict(authority.permissions) == {"repository": "write"}
    assert authority.authority_gap == (
        "write-repository-spans-files-prs-and-releases",
    )


def test_map_004_v15_adapter_fails_closed_on_other_major() -> None:
    authority = ForgejoAuthorityAdapter(16).translate(Capability.REPO_READ, repository("forgejo"))
    assert not authority.permissions
    assert authority.authority_gap == ("unsupported-forgejo-major:16",)


def test_map_005_admin_is_marked_proxy_only() -> None:
    authority = GitHubAuthorityAdapter().translate(Capability.REPO_ADMIN, repository("github"))
    assert "administration-write-is-proxy-only" in authority.authority_gap


def test_managed_ssh_alias_remote_normalizes_without_global_git_config() -> None:
    assert normalize_remote("github-supervised:owner/repo-a.git") == (
        "github-supervised",
        "owner/repo-a",
    )
