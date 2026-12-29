"""Unit tests for upstream drift noise filtering, formatting, and CLI output."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from hacs_conformance import cli
from hacs_conformance.upstream_sync import (
    DRIFT_ISSUE_MARKER,
    UPSTREAM_SOURCES,
    _matches,
    check_upstream_drift,
    format_drift_report,
)

CORE_SOURCE = next(s for s in UPSTREAM_SOURCES if s.repo == "home-assistant/core")

EXCLUDED_CORE_FILES = (
    "script/hassfest/quality_scale.py",
    "script/hassfest/requirements.py",
    "script/hassfest/codeowners.py",
    "script/hassfest/core_files.py",
    "script/hassfest/docker.py",
    "script/hassfest/mypy_config.py",
)

TRACKED_CORE_FILES = (
    "script/hassfest/manifest.py",
    "script/hassfest/services.py",
    "script/hassfest/translations.py",
    "script/hassfest/quality_scale_validation/runtime_data.py",
    "packages/hassfest/hassfest/requirements_util.py",
)


def test_core_source_excludes_noisy_files_only() -> None:
    for path in EXCLUDED_CORE_FILES:
        assert not _matches(path, CORE_SOURCE), f"Expected excluded: {path}"
    for path in TRACKED_CORE_FILES:
        assert _matches(path, CORE_SOURCE), f"Expected tracked: {path}"


def test_check_upstream_drift_ignores_excluded_lock_entries(tmp_path: Path) -> None:
    lock_file = tmp_path / "upstream_docs_lock.json"
    lock_data = {
        "generated_at": "2026-12-29T00:00:00+00:00",
        "sources": {
            s.repo: {
                "branch": s.branch,
                "tree_sha": "abc",
                "truncated": False,
                "files": (
                    {
                        "script/hassfest/manifest.py": "sha-manifest",
                        "script/hassfest/requirements.py": "sha-old-excluded",
                    }
                    if s.repo == "home-assistant/core"
                    else {}
                ),
            }
            for s in UPSTREAM_SOURCES
        },
    }
    lock_file.write_text(json.dumps(lock_data), encoding="utf-8")

    def fake_snapshot(source, token):  # noqa: ANN001, ANN202
        files = {"script/hassfest/manifest.py": "sha-manifest"} if source.repo == "home-assistant/core" else {}
        return {"branch": source.branch, "tree_sha": "def", "truncated": False, "files": files}

    with patch("hacs_conformance.upstream_sync.fetch_source_snapshot", side_effect=fake_snapshot):
        has_drift, diffs = check_upstream_drift(lock_file)

    assert not has_drift
    assert diffs == []


def test_check_upstream_drift_detects_added_modified_removed(tmp_path: Path) -> None:
    lock_file = tmp_path / "upstream_docs_lock.json"
    lock_data = {
        "generated_at": "2026-12-29T00:00:00+00:00",
        "sources": {
            s.repo: {
                "branch": s.branch,
                "tree_sha": "abc",
                "truncated": False,
                "files": (
                    {
                        "script/hassfest/manifest.py": "sha-1",
                        "script/hassfest/old_check.py": "sha-old",
                    }
                    if s.repo == "home-assistant/core"
                    else {}
                ),
            }
            for s in UPSTREAM_SOURCES
        },
    }
    lock_file.write_text(json.dumps(lock_data), encoding="utf-8")

    def fake_snapshot(source, token):  # noqa: ANN001, ANN202
        files = (
            {
                "script/hassfest/manifest.py": "sha-2",
                "script/hassfest/new_check.py": "sha-new",
            }
            if source.repo == "home-assistant/core"
            else {}
        )
        return {"branch": source.branch, "tree_sha": "def", "truncated": False, "files": files}

    with patch("hacs_conformance.upstream_sync.fetch_source_snapshot", side_effect=fake_snapshot):
        has_drift, diffs = check_upstream_drift(lock_file)

    assert has_drift
    assert len(diffs) == 1
    assert diffs[0]["added"] == ["script/hassfest/new_check.py"]
    assert diffs[0]["modified"] == ["script/hassfest/manifest.py"]
    assert diffs[0]["removed"] == ["script/hassfest/old_check.py"]


def test_format_drift_report_plain_and_markdown() -> None:
    diffs = [
        {
            "repo": "home-assistant/core",
            "branch": "dev",
            "added": ["script/hassfest/new.py"],
            "modified": ["script/hassfest/manifest.py"],
            "removed": ["script/hassfest/old.py"],
        }
    ]

    plain = format_drift_report(diffs, markdown=False)
    assert "DRIFT DETECTED" in plain
    assert "=== home-assistant/core (dev) ===" in plain
    assert "[MODIFIED] script/hassfest/manifest.py -> https://raw.githubusercontent.com/home-assistant/core/dev/script/hassfest/manifest.py" in plain
    assert DRIFT_ISSUE_MARKER not in plain

    md = format_drift_report(diffs, markdown=True)
    assert md.startswith(DRIFT_ISSUE_MARKER)
    assert "### `home-assistant/core` (`dev`)" in md
    assert "- **[ADDED]** [`script/hassfest/new.py`](https://raw.githubusercontent.com/home-assistant/core/dev/script/hassfest/new.py)" in md
    assert "- **[MODIFIED]** [`script/hassfest/manifest.py`](https://raw.githubusercontent.com/home-assistant/core/dev/script/hassfest/manifest.py)" in md
    assert "- **[REMOVED]** [`script/hassfest/old.py`](https://raw.githubusercontent.com/home-assistant/core/dev/script/hassfest/old.py)" in md
    assert "### Next Steps" in md
    assert "python -m hacs_conformance --update-upstream-lock" in md

    assert "**UP TO DATE**" in format_drift_report([], markdown=True)


def test_cli_check_upstream_docs_markdown_output(tmp_path: Path) -> None:
    lock_file = tmp_path / "lock.json"
    out_file = tmp_path / "drift.md"
    lock_file.write_text("{}", encoding="utf-8")

    with patch("hacs_conformance.cli.check_upstream_drift", return_value=(False, [])):
        rc = cli.main(
            ["--check-upstream-docs", "--format", "markdown", "--output", str(out_file), "--lock-file", str(lock_file)]
        )
    assert rc == 0
    assert "**UP TO DATE**" in out_file.read_text(encoding="utf-8")

    sample_diffs = [
        {
            "repo": "hacs/integration",
            "branch": "main",
            "added": [],
            "modified": ["action/action.py"],
            "removed": [],
        }
    ]
    with patch("hacs_conformance.cli.check_upstream_drift", return_value=(True, sample_diffs)):
        rc = cli.main(
            ["--check-upstream-docs", "--format", "markdown", "--output", str(out_file), "--lock-file", str(lock_file)]
        )
    assert rc == 2
    content = out_file.read_text(encoding="utf-8")
    assert DRIFT_ISSUE_MARKER in content
    assert "https://raw.githubusercontent.com/hacs/integration/main/action/action.py" in content
