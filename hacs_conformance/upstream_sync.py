"""Deterministic zero-token upstream documentation & validator drift checker."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .utils import DEFAULT_LOCK_PATH, fetch_json_url, get_github_token


@dataclass(frozen=True)
class UpstreamSource:
    """Upstream GitHub repository and path prefixes to track for drift."""

    repo: str
    branch: str
    prefixes: tuple[str, ...]
    suffixes: tuple[str, ...] = (".md", ".py", ".yml", ".yaml", ".json")
    exclude_paths: tuple[str, ...] = ()


DRIFT_ISSUE_MARKER = "<!-- hacs-conformance-upstream-drift -->"


UPSTREAM_SOURCES: tuple[UpstreamSource, ...] = (
    UpstreamSource(
        repo="home-assistant/contributors.home-assistant.io",
        branch="main",
        prefixes=(
            "source/security/",
            "source/marketplace/",
            "source/frontend/custom-ui/",
            "source/frontend/reference/",
            "src/content/docs/security/",
            "src/content/docs/marketplace/",
            "src/content/docs/frontend/",
            "docs/security/",
            "docs/marketplace/",
            "docs/frontend/",
            "security/",
            "marketplace/",
            "frontend/",
        ),
        suffixes=(".md", ".mdx"),
    ),
    UpstreamSource(
        repo="home-assistant/developers.home-assistant",
        branch="master",
        prefixes=(
            "docs/core/",
            "docs/frontend/custom-ui/",
            "docs/internationalization/",
            "docs/asyncio_",
            "docs/auth_permissions",
            "docs/creating_integration_",
            "docs/device_registry_index",
            "docs/entity_registry_index",
            "blog/2026-",
            "blog/2027-",
        ),
        suffixes=(".md", ".mdx"),
    ),
    UpstreamSource(
        repo="hacs/documentation",
        branch="main",
        prefixes=("source/docs/publish/", "source/docs/marketplace"),
        suffixes=(".md", ".mdx"),
    ),
    UpstreamSource(
        repo="hacs/integration",
        branch="main",
        prefixes=(
            "custom_components/hacs/validate/",
            "custom_components/hacs/utils/validate.py",
            "custom_components/hacs/utils/integration_categories.py",
            "custom_components/hacs/utils/integration_connectivity.py",
            "action/action.py",
        ),
        suffixes=(".py",),
    ),
    UpstreamSource(
        repo="home-assistant/core",
        branch="dev",
        prefixes=("script/hassfest/", "packages/hassfest/hassfest/"),
        suffixes=(".py",),
        exclude_paths=(
            "script/hassfest/quality_scale.py",
            "script/hassfest/requirements.py",
            "script/hassfest/codeowners.py",
            "script/hassfest/core_files.py",
            "script/hassfest/docker.py",
            "script/hassfest/mypy_config.py",
        ),
    ),
    UpstreamSource(
        repo="hacs/default",
        branch="master",
        prefixes=(".github/workflows/checks.yml", "scripts/check/"),
        suffixes=(".py", ".yml", ".yaml"),
    ),
)


def _matches(path: str, source: UpstreamSource) -> bool:
    """Return True if a repository file path matches the tracked filter."""
    if path in source.exclude_paths:
        return False
    if not path.endswith(source.suffixes):
        return False
    return any(path.startswith(prefix) for prefix in source.prefixes)


def fetch_source_snapshot(source: UpstreamSource, token: str | None) -> dict[str, Any]:
    """Fetch recursive git tree metadata for one upstream source."""
    url = f"https://api.github.com/repos/{source.repo}/git/trees/{source.branch}?recursive=1"
    data = fetch_json_url(url, token=token, timeout=30)
    files: dict[str, str] = {}
    for entry in data.get("tree", []):
        if entry.get("type") != "blob":
            continue
        path = str(entry.get("path", ""))
        sha = str(entry.get("sha", ""))
        if path and sha and _matches(path, source):
            files[path] = sha
    # Fallback: if contributors repo uses an unexpected root layout, match segment keywords.
    if not files and source.repo == "home-assistant/contributors.home-assistant.io":
        for entry in data.get("tree", []):
            if entry.get("type") != "blob":
                continue
            path = str(entry.get("path", ""))
            sha = str(entry.get("sha", ""))
            if path.endswith(source.suffixes) and any(
                seg in f"/{path}" for seg in ("/security/", "/marketplace/", "/frontend/custom-ui/")
            ):
                files[path] = sha
    return {
        "branch": source.branch,
        "tree_sha": str(data.get("sha", "")),
        "truncated": bool(data.get("truncated", False)),
        "files": dict(sorted(files.items())),
    }


def update_upstream_lock(lock_path: Path = DEFAULT_LOCK_PATH) -> dict[str, Any]:
    """Fetch live upstream git trees and persist the lockfile."""
    token = get_github_token()
    sources: dict[str, Any] = {}
    for source in UPSTREAM_SOURCES:
        sources[source.repo] = fetch_source_snapshot(source, token=token)

    lock_data: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "sources": sources,
    }
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")
    return lock_data


def check_upstream_drift(lock_path: Path = DEFAULT_LOCK_PATH) -> tuple[bool, list[dict[str, Any]]]:
    """Compare live upstream git trees against the lockfile.

    Returns (has_drift, diffs).
    """
    if not lock_path.is_file():
        return True, [{"repo": "*", "error": f"Lockfile missing: {lock_path}"}]

    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    old_sources: dict[str, Any] = lock_data.get("sources", {})
    token = get_github_token()

    diffs: list[dict[str, Any]] = []
    for source in UPSTREAM_SOURCES:
        live = fetch_source_snapshot(source, token=token)
        old_files: dict[str, str] = {
            path: sha
            for path, sha in old_sources.get(source.repo, {}).get("files", {}).items()
            if path not in source.exclude_paths
        }
        new_files: dict[str, str] = live["files"]

        added = sorted(set(new_files) - set(old_files))
        removed = sorted(set(old_files) - set(new_files))
        modified = sorted(p for p in set(new_files) & set(old_files) if new_files[p] != old_files[p])

        if added or removed or modified:
            diffs.append(
                {
                    "repo": source.repo,
                    "branch": source.branch,
                    "added": added,
                    "modified": modified,
                    "removed": removed,
                }
            )
    return bool(diffs), diffs


def format_drift_report(diffs: list[dict[str, Any]], *, markdown: bool = False) -> str:
    """Format upstream drift output with direct GitHub raw URLs for changed files."""
    if markdown:
        if not diffs:
            return "Upstream HACS/HA documentation & validator lock is **UP TO DATE** (0 changes).\n"
        lines = [
            DRIFT_ISSUE_MARKER,
            "## Upstream HA/HACS Documentation & Validator Drift Detected",
        ]
        for diff in diffs:
            if "error" in diff:
                lines.append(f"\n- **ERROR**: {diff['error']}")
                continue
            repo = diff["repo"]
            branch = diff["branch"]
            lines.append(f"\n### `{repo}` (`{branch}`)")
            for kind in ("added", "modified", "removed"):
                for path in diff[kind]:
                    raw_url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
                    lines.append(f"- **[{kind.upper()}]** [`{path}`]({raw_url})")
        lines.extend(
            [
                "",
                "### Next Steps",
                "- [ ] Read ONLY the listed URLs above (e.g. with a lightweight flash agent)",
                "- [ ] Update `hacs-conformance` rules/tests if custom-integration requirements changed",
                "- [ ] Run `python -m hacs_conformance --update-upstream-lock`",
                "- [ ] Run `ruff check . && pytest`, commit, and push `main` + tag `v1`",
            ]
        )
        return "\n".join(lines) + "\n"

    if not diffs:
        return "Upstream HACS/HA documentation & validator lock is UP TO DATE (0 changes).\n"
    lines = ["Upstream HACS/HA documentation & validator DRIFT DETECTED:"]
    for diff in diffs:
        if "error" in diff:
            lines.append(f"  ERROR: {diff['error']}")
            continue
        repo = diff["repo"]
        branch = diff["branch"]
        lines.append(f"\n=== {repo} ({branch}) ===")
        for kind in ("added", "modified", "removed"):
            for path in diff[kind]:
                raw_url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
                lines.append(f"  [{kind.upper()}] {path} -> {raw_url}")
    lines.append(
        "\nRun a lightweight flash agent on ONLY the listed URLs above, update hacs-conformance rules, "
        "then run `hacs-conformance --update-upstream-lock`."
    )
    return "\n".join(lines) + "\n"
