"""Shared utilities for file loading, git inspection, and reference data."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from .models import Category

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional fallback
    yaml = None

DATA_DIR = Path(__file__).parent / "data"
REF_DATA_PATH = DATA_DIR / "reference_data.json"
DEFAULT_LOCK_PATH = DATA_DIR / "upstream_docs_lock.json"

SKIP_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "node_modules",
        ".venv",
        "venv",
        "MagicMock",
        "decompiled",
    }
)


@lru_cache(maxsize=1)
def load_reference_data() -> dict[str, set[str]]:
    """Load embedded HACS/Home Assistant reference sets."""
    raw = json.loads(REF_DATA_PATH.read_text(encoding="utf-8"))
    return {
        "integration_categories": set(raw.get("integration_categories", [])),
        "integration_connectivity": set(raw.get("integration_connectivity", [])),
        "iso_countries": set(raw.get("iso_countries", [])),
        "core_domains": set(raw.get("core_domains", [])),
    }


def read_json(path: Path) -> tuple[Any | None, str | None]:
    """Read and parse JSON, returning (data, error_message)."""
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        return None, str(err)


def read_yaml(path: Path) -> tuple[Any | None, str | None]:
    """Read and parse YAML safely (rejects custom tags like !include / !secret)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        return None, str(err)

    if yaml is not None:
        try:
            return yaml.safe_load(text), None
        except Exception as err:  # noqa: BLE001
            return None, str(err)

    # Minimal fallback when PyYAML is not installed: flag custom YAML tags & tabs.
    tag_match = re.search(r"!(?:include|secret|env_var|input|lambda)\b", text)
    if tag_match:
        return None, f"Disallowed YAML tag found: {tag_match.group(0)}"
    return {"_raw": text}, None


def read_text_safe(path: Path) -> str:
    """Read UTF-8 text replacing invalid bytes."""
    return path.read_text(encoding="utf-8", errors="replace")


def rel_path(root: Path, path: Path) -> str:
    """Return POSIX relative path from repo root."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _git_bin() -> str | None:
    return shutil.which("git")


def get_git_remote_slug(repo_path: Path) -> str | None:
    """Extract GitHub 'owner/repo' slug from git remote origin, if present."""
    git = _git_bin()
    if not git or not (repo_path / ".git").exists():
        return None
    try:
        res = subprocess.run(  # noqa: S603
            [git, "-C", str(repo_path), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0:
            return None
        url = res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None

    match = re.search(r"github\.com[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?$", url, re.IGNORECASE)
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


def list_repo_files(repo_path: Path) -> list[Path]:
    """List repository files (preferring `git ls-files` when inside a git repo)."""
    git = _git_bin()
    if git and (repo_path / ".git").exists():
        try:
            res = subprocess.run(  # noqa: S603
                [git, "-C", str(repo_path), "ls-files", "-z"],
                capture_output=True,
                timeout=10,
                check=False,
            )
            if res.returncode == 0:
                files = []
                for raw in res.stdout.split(b"\0"):
                    if not raw:
                        continue
                    candidate = repo_path / raw.decode("utf-8", errors="replace")
                    if candidate.is_file():
                        files.append(candidate)
                return files
        except (OSError, subprocess.SubprocessError):
            pass

    files = []
    for root, dirs, filenames in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        root_p = Path(root)
        for name in filenames:
            files.append(root_p / name)
    return files


@dataclass(frozen=True)
class RepoProfile:
    """Multi-signal detected category and capability profile for a repository."""

    category: Category
    reason: str
    declared_workflow_category: str | None
    has_python: bool
    has_frontend_js: bool
    has_pytest: bool
    has_package_json: bool

    @property
    def capabilities(self) -> list[str]:
        """Return human-readable capability labels."""
        caps: list[str] = []
        if self.has_python:
            caps.append("Python")
        if self.has_frontend_js:
            caps.append("Frontend JS/TS")
        if self.has_pytest:
            caps.append("pytest suite")
        if self.has_package_json:
            caps.append("npm/package.json")
        return caps

    def to_dict(self) -> dict[str, object]:
        """Serialize profile to JSON-compatible dict."""
        return {
            "category": self.category.value,
            "detection_reason": self.reason,
            "declared_workflow_category": self.declared_workflow_category,
            "has_python": self.has_python,
            "has_frontend_js": self.has_frontend_js,
            "has_pytest": self.has_pytest,
            "has_package_json": self.has_package_json,
            "capabilities": self.capabilities,
        }


def detect_declared_workflow_category(repo_path: Path) -> str | None:
    """Return the `category:` declared in `.github/workflows/*.y*ml` for `hacs/action`, if any."""
    wf_dir = repo_path / ".github" / "workflows"
    if not wf_dir.is_dir():
        return None
    for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        text = read_text_safe(wf)
        if "hacs/action" not in text:
            continue
        match = re.search(r"hacs/action[\s\S]{0,240}?\bcategory\s*:\s*['\"]?([a-z_]+)['\"]?", text)
        if match:
            return match.group(1).strip().lower()
    return None


def _has_frontend_js(repo_path: Path, category: Category) -> bool:
    """Return True if the repository contains frontend JS/MJS/TS files."""
    if category == Category.PLUGIN:
        for base in (repo_path / "src", repo_path / "dist", repo_path):
            if base.is_dir():
                pattern = "*.js" if base == repo_path else "**/*"
                if any(
                    p.is_file() and p.suffix in (".js", ".mjs", ".ts") and "node_modules" not in p.parts
                    for p in base.glob(pattern)
                ):
                    return True
        return False
    if category == Category.INTEGRATION:
        int_dir, _ = find_integration_dir(repo_path)
        if int_dir:
            for sub in ("frontend", "www", "js", "dist"):
                p = int_dir / sub
                if p.is_dir() and any(f.suffix in (".js", ".mjs", ".ts") for f in p.rglob("*") if f.is_file()):
                    return True
            if any(int_dir.glob("*.js")):
                return True
    return False


def detect_repo_profile(repo_path: Path) -> RepoProfile:
    """Detect HACS category and hybrid capabilities using multi-signal inspection."""
    declared = detect_declared_workflow_category(repo_path)
    has_pkg = (repo_path / "package.json").is_file()
    hacs_json, _ = read_json(repo_path / "hacs.json")
    filename = str(hacs_json.get("filename", "")) if isinstance(hacs_json, dict) else ""

    if (repo_path / "custom_components").is_dir() or (repo_path / "manifest.json").is_file():
        cat, reason = Category.INTEGRATION, "found custom_components/ or manifest.json"
    elif (repo_path / "themes").is_dir() and (
        any((repo_path / "themes").glob("*.yaml")) or any((repo_path / "themes").glob("*.yml"))
    ):
        cat, reason = Category.THEME, "found themes/*.yaml"
    elif (repo_path / "apps").is_dir():
        cat, reason = Category.APPDAEMON, "found apps/ directory"
    elif (repo_path / "python_scripts").is_dir():
        cat, reason = Category.PYTHON_SCRIPT, "found python_scripts/ directory"
    elif filename.endswith(".jinja") or any(repo_path.glob("*.jinja")):
        cat, reason = Category.TEMPLATE, "found .jinja template or hacs.json filename"
    elif (
        filename.endswith(".js")
        or ((repo_path / "dist").is_dir() and any((repo_path / "dist").glob("*.js")))
        or any(repo_path.glob("*.js"))
        or has_pkg
        or any((repo_path / cfg).is_file() for cfg in ("rollup.config.js", "rollup.config.mjs", "vite.config.ts", "tsconfig.json"))
    ):
        cat, reason = Category.PLUGIN, "found JS/TS card entrypoint or package.json/bundler config"
    elif declared in {c.value for c in Category}:
        cat, reason = Category(declared), f"declared in workflow hacs/action category: {declared}"
    else:
        cat, reason = Category.INTEGRATION, "default fallback"

    has_py = False
    if cat == Category.INTEGRATION:
        int_dir, _ = find_integration_dir(repo_path)
        has_py = bool(int_dir and any(int_dir.rglob("*.py")))
    elif cat == Category.APPDAEMON:
        has_py = any((repo_path / "apps").rglob("*.py"))
    elif cat == Category.PYTHON_SCRIPT:
        has_py = any((repo_path / "python_scripts").glob("*.py"))

    tests_dir = repo_path / "tests"
    has_pytest = bool(
        tests_dir.is_dir() and (any(tests_dir.rglob("test_*.py")) or any(tests_dir.rglob("*_test.py")))
    )

    return RepoProfile(
        category=cat,
        reason=reason,
        declared_workflow_category=declared,
        has_python=has_py,
        has_frontend_js=_has_frontend_js(repo_path, cat),
        has_pytest=has_pytest,
        has_package_json=has_pkg,
    )


def detect_category(repo_path: Path) -> Category:
    """Auto-detect the HACS category for a repository."""
    return detect_repo_profile(repo_path).category


def find_integration_dir(repo_path: Path) -> tuple[Path | None, list[Path]]:
    """Return (primary_integration_dir, all_integration_dirs) for an integration repo."""
    hacs_json, _ = read_json(repo_path / "hacs.json")
    content_in_root = isinstance(hacs_json, dict) and bool(hacs_json.get("content_in_root"))
    if content_in_root and (repo_path / "manifest.json").is_file():
        return repo_path, [repo_path]

    cc_dir = repo_path / "custom_components"
    if not cc_dir.is_dir():
        return None, []
    dirs = sorted(p for p in cc_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
    return (dirs[0] if dirs else None), dirs


def get_github_token() -> str | None:
    """Retrieve a GitHub token from environment or git credential helper."""
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        if val := os.environ.get(env_key):
            return val.strip()
    git = _git_bin()
    if not git:
        return None
    try:
        res = subprocess.run(  # noqa: S603
            [git, "credential", "fill"],
            input="protocol=https\nhost=github.com\n\n",
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if line.startswith("password="):
                    return line.split("=", 1)[1].strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def fetch_json_url(url: str, *, token: str | None = None, timeout: int = 20) -> Any:
    """Fetch JSON over HTTPS only (blocks non-HTTPS schemes)."""
    if not url.startswith("https://"):
        raise ValueError(f"Only HTTPS URLs are permitted: {url}")
    headers = {"User-Agent": "hacs-conformance/0.1", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))
