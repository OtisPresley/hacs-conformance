"""Metadata, repository structure, brand, translation, and workflow checks."""

from __future__ import annotations

import ast
import re
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..models import Category, RepoReport, Severity
from ..utils import (
    detect_declared_workflow_category,
    fetch_json_url,
    find_integration_dir,
    get_git_remote_slug,
    list_repo_files,
    load_reference_data,
    read_json,
    read_text_safe,
    read_yaml,
    rel_path,
)

HACS_JSON_ALLOWED_KEYS = frozenset(
    {
        "name",
        "content_in_root",
        "country",
        "filename",
        "hacs",
        "hide_default_branch",
        "homeassistant",
        "persistent_directory",
        "render_readme",
        "zip_release",
    }
)

VALID_IOT_CLASSES = frozenset(
    {
        "assumed_state",
        "cloud_polling",
        "cloud_push",
        "calculated",
        "local_polling",
        "local_push",
    }
)

VALID_INTEGRATION_TYPES = frozenset(
    {"device", "entity", "hardware", "helper", "hub", "service", "system", "virtual"}
)

DISCOVERY_KEYS = ("dhcp", "zeroconf", "ssdp", "bluetooth", "homekit", "mqtt", "usb")

DOMAIN_RE = re.compile(r"^[a-z0-9_-]+$")
VERSION_RE = re.compile(r"^[vV]?\d+\.\d+(?:\.\d+)?(?:(?:a|b|rc|\.dev|\.post)\d+|[-+][A-Za-z0-9.-]+)?$")
CODEOWNER_RE = re.compile(r"^@[A-Za-z0-9-]+$")
USES_ACTION_MAJOR_RE = re.compile(r"uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@v(\d+)(?:\.\d+)*\b")
NODE24_MIN_ACTION_MAJORS: dict[str, tuple[int, str]] = {
    "actions/checkout": (5, "v7"),
    "actions/setup-python": (6, "v7"),
    "actions/github-script": (8, "v9"),
    "actions/upload-artifact": (6, "v7"),
    "actions/cache": (5, "v6"),
}
PLACEHOLDER_SINGLE_QUOTE_RE = re.compile(r"'\{\w+\}'")
REF_KEY_RE = re.compile(r"\[%key:[^%]+%\]")
HTML_TAG_RE = re.compile(r"<[a-zA-Z/][^>]*>")
INVALID_PLACEHOLDER_RE = re.compile(r"\{([^}]+)\}")
IMAGE_IGNORED_TOKENS = ("-shield", "img.shields.io", "buymeacoffee.com")

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
IHDR_START = b"\x00\x00\x00\x0dIHDR"
ALLOWED_BRAND_IMAGES = frozenset(
    {
        "icon.png",
        "logo.png",
        "icon@2x.png",
        "logo@2x.png",
        "dark_icon.png",
        "dark_logo.png",
        "dark_icon@2x.png",
        "dark_logo@2x.png",
    }
)
BRAND_FALLBACKS: dict[str, list[str]] = {
    "logo.png": ["icon.png"],
    "icon@2x.png": ["icon.png"],
    "logo@2x.png": ["logo.png", "icon.png"],
    "dark_icon.png": ["icon.png"],
    "dark_logo.png": ["dark_icon.png", "logo.png", "icon.png"],
    "dark_icon@2x.png": ["icon@2x.png", "icon.png"],
    "dark_logo@2x.png": ["dark_icon@2x.png", "logo@2x.png", "logo.png", "icon.png"],
}
BRAND_ICON_SIZES = {"icon.png": 256, "icon@2x.png": 512}
BRAND_LOGO_SHORT_SIDE = {"logo.png": (128, 256), "logo@2x.png": (256, 512)}

OSI_LICENSE_SIGNATURES = (
    "mit license",
    "permission is hereby granted, free of charge",
    "apache license",
    "version 2.0, january 2004",
    "gnu general public license",
    "gnu lesser general public license",
    "bsd 2-clause",
    "bsd 3-clause",
    "redistribution and use in source and binary forms",
    "mozilla public license",
    "eclipse public license",
    "isc license",
    "the unlicense",
    "this is free and unencumbered software",
)

NON_OSI_SIGNATURES = (
    "non-commercial",
    "noncommercial",
    "all rights reserved",
    "proprietary",
    "personal use only",
)

UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:"
    r"github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.full_name|user\.login)|"
    r"github\.head_ref|"
    r"github\.event\.issue\.(?:title|body)|"
    r"github\.event\.comment\.body|"
    r"github\.event\.review\.body|"
    r"github\.event\.commits"
    r")[^}]*\}\}"
)

DOC_HACS_START = "https://hacs.xyz/docs/publish/start"
DOC_HACS_INCLUDE = "https://hacs.xyz/docs/publish/include"
DOC_CATALOG = "https://contributors.home-assistant.io/marketplace/guides/catalog/"
DOC_MP_VALID = "https://contributors.home-assistant.io/marketplace/reference/validation/"
DOC_BRANDS = "https://developers.home-assistant.io/docs/core/integration/brand_images"
DOC_TRANS = "https://developers.home-assistant.io/docs/internationalization/custom_integration"
DOC_SEC_REVIEW = "https://contributors.home-assistant.io/security/guides/reviewing/"
DOC_MANIFEST = "https://developers.home-assistant.io/docs/creating_integration_manifest"

MAX_REPO_BYTES = 100 * 1024 * 1024
MAX_REPO_FILES = 50_000
MAX_TEMPLATE_BYTES = 5 * 1024 * 1024


def run(repo_path: Path, category: Category, report: RepoReport, *, check_remote: bool = False) -> None:
    """Run metadata, category structure, brand, translation, and workflow checks."""
    ref = load_reference_data()
    if check_remote and category == Category.INTEGRATION:
        try:
            live = fetch_json_url("https://next.home-assistant.io/integrations.json", timeout=10)
            if isinstance(live, list):
                ref["core_domains"].update(str(d) for d in live)
        except Exception:  # noqa: BLE001, S110
            pass  # Fall back to embedded core domains snapshot.

    git_slug = get_git_remote_slug(repo_path)
    files = list_repo_files(repo_path)

    _check_repo_limits(repo_path, files, report)
    _check_workflow_category_match(repo_path, category, report)
    hacs_json = _check_hacs_json(repo_path, category, ref, report)
    _check_license(repo_path, report)
    _check_readme(repo_path, category, report)
    _check_category_structure(repo_path, category, hacs_json, ref, git_slug, report)
    _check_workflows(repo_path, category, report)


def _check_workflow_category_match(repo_path: Path, category: Category, report: RepoReport) -> None:
    """Flag mismatches between detected filesystem category and workflow `hacs/action` category."""
    declared = detect_declared_workflow_category(repo_path)
    if declared and declared != category.value:
        report.add(
            "HACS-META-003",
            "META",
            ".github/workflows",
            f"Workflow `hacs/action` declares `category: {declared}`, but repository layout detected `{category.value}`.",
            f"Update `hacs/action` `category:` to `{category.value}` (or fix the repository directory structure).",
            "https://hacs.xyz/docs/publish/action",
        )


def _check_repo_limits(repo_path: Path, files: list[Path], report: RepoReport) -> None:
    """Enforce Marketplace 100 MiB and 50,000 file runtime limits."""
    if len(files) > MAX_REPO_FILES:
        report.add(
            "HACS-META-001",
            "META",
            ".",
            f"Repository tracks {len(files)} files, exceeding the 50,000 file Marketplace limit.",
            "Remove unnecessary tracked files or build artifacts from the repository.",
            DOC_MP_VALID,
        )
    total_bytes = 0
    for f in files:
        try:
            total_bytes += f.stat().st_size
        except OSError:
            continue
    if total_bytes > MAX_REPO_BYTES:
        mb = total_bytes / (1024 * 1024)
        report.add(
            "HACS-META-002",
            "META",
            ".",
            f"Repository tracked size is {mb:.1f} MiB, exceeding the 100 MiB Marketplace limit.",
            "Reduce large binary assets or move media out of the repository.",
            DOC_MP_VALID,
        )


def _check_hacs_json(
    repo_path: Path,
    category: Category,
    ref: dict[str, set[str]],
    report: RepoReport,
) -> dict[str, Any] | None:
    """Validate hacs.json against HACS_MANIFEST_JSON_SCHEMA."""
    hacs_path = repo_path / "hacs.json"
    if not hacs_path.is_file():
        report.add(
            "HACS-META-010",
            "META",
            "hacs.json",
            "Missing required `hacs.json` at repository root.",
            "Add `hacs.json` with at least `{\"name\": \"...\"}`.",
            DOC_HACS_START,
        )
        return None

    data, err = read_json(hacs_path)
    if err or not isinstance(data, dict):
        report.add(
            "HACS-META-011",
            "META",
            "hacs.json",
            f"Invalid JSON in `hacs.json`: {err or 'root value must be an object'}.",
            "Fix JSON syntax so `hacs.json` parses as a JSON object.",
            DOC_HACS_START,
        )
        return None

    unknown = sorted(set(data.keys()) - HACS_JSON_ALLOWED_KEYS)
    for key in unknown:
        report.add(
            "HACS-META-012",
            "META",
            "hacs.json",
            f"Unknown key `{key}` in `hacs.json` (HACS schema rejects extra keys).",
            f"Remove `{key}` from `hacs.json`.",
            DOC_HACS_START,
        )

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        report.add(
            "HACS-META-013",
            "META",
            "hacs.json",
            "`hacs.json` must define a non-empty string `name`.",
            "Set `\"name\": \"<Display Name>\"` in `hacs.json`.",
            DOC_HACS_START,
        )

    if "country" in data:
        countries = data["country"]
        vals = [countries] if isinstance(countries, str) else countries
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            report.add(
                "HACS-META-014",
                "META",
                "hacs.json",
                "`country` in `hacs.json` must be an ISO 3166-1 alpha-2 string or list of strings.",
                "Use valid 2-letter country codes such as `\"US\"` or `[\"NO\", \"SE\"]`.",
                DOC_HACS_START,
            )
        else:
            for c in vals:
                if c.upper() not in ref["iso_countries"]:
                    report.add(
                        "HACS-META-014",
                        "META",
                        "hacs.json",
                        f"Invalid ISO country code `{c}` in `hacs.json`.",
                        "Use valid ISO 3166-1 alpha-2 codes.",
                        DOC_HACS_START,
                    )

    if data.get("zip_release"):
        if category == Category.TEMPLATE:
            report.add(
                "HACS-META-015",
                "META",
                "hacs.json",
                "`zip_release` is not allowed for `template` repositories.",
                "Remove `zip_release` from `hacs.json`.",
                DOC_MP_VALID,
            )
        elif category != Category.INTEGRATION:
            report.add(
                "HACS-META-015",
                "META",
                "hacs.json",
                f"`zip_release` is only supported for integrations (not `{category.value}`).",
                "Remove `zip_release` from `hacs.json`.",
                DOC_HACS_START,
            )
        elif not isinstance(data.get("filename"), str) or not data["filename"].strip():
            report.add(
                "HACS-META-016",
                "META",
                "hacs.json",
                "`zip_release: true` requires `filename` to be set in `hacs.json`.",
                "Add `\"filename\": \"<archive>.zip\"` to `hacs.json`.",
                DOC_HACS_START,
            )

    if "persistent_directory" in data:
        pdir = data["persistent_directory"]
        if category != Category.INTEGRATION:
            report.add(
                "HACS-META-017",
                "META",
                "hacs.json",
                "`persistent_directory` is only supported for integrations.",
                "Remove `persistent_directory` from `hacs.json`.",
                DOC_HACS_START,
            )
        elif not isinstance(pdir, str) or pdir.startswith("/") or ".." in Path(pdir).parts:
            report.add(
                "HACS-META-017",
                "META",
                "hacs.json",
                f"Invalid `persistent_directory` value `{pdir}` (must be relative without `..`).",
                "Use a safe relative subdirectory name inside the integration folder.",
                DOC_HACS_START,
            )

    return data


def _check_license(repo_path: Path, report: RepoReport) -> None:
    """Verify repository ships a recognizable OSI-approved license."""
    lic_path = next(
        (repo_path / name for name in ("LICENSE", "LICENSE.md", "LICENSE.txt") if (repo_path / name).is_file()),
        None,
    )
    if lic_path is None:
        report.add(
            "HACS-META-020",
            "META",
            "LICENSE",
            "Missing `LICENSE` file at repository root.",
            "Add an OSI-approved license file (e.g. MIT, Apache-2.0, GPL-3.0).",
            DOC_HACS_INCLUDE,
        )
        return

    text = read_text_safe(lic_path).lower()
    if len(text.strip()) < 80:
        report.add(
            "HACS-META-021",
            "META",
            lic_path.name,
            f"`{lic_path.name}` is too short for GitHub to detect an OSI license (risks `NOASSERTION`).",
            "Replace with the full standard text of an OSI-approved license.",
            DOC_HACS_INCLUDE,
        )
        return
    if any(sig in text for sig in NON_OSI_SIGNATURES):
        report.add(
            "HACS-META-022",
            "META",
            lic_path.name,
            f"`{lic_path.name}` appears to contain non-OSI/restrictive licensing terms.",
            "Use an OSI-approved license with no non-commercial or proprietary restrictions.",
            DOC_HACS_INCLUDE,
        )
    elif not any(sig in text for sig in OSI_LICENSE_SIGNATURES):
        report.add(
            "HACS-META-021",
            "META",
            lic_path.name,
            f"`{lic_path.name}` does not match a standard OSI-approved license signature (risks `NOASSERTION`).",
            "Use the canonical OSI license text (MIT, Apache-2.0, BSD, GPL-3.0, etc.).",
            DOC_HACS_INCLUDE,
        )


def _check_readme(repo_path: Path, category: Category, report: RepoReport) -> None:
    """Validate README existence, images (plugin/theme), and catalog-first install instructions."""
    readme_path = next(
        (repo_path / n for n in ("README.md", "README", "info.md", "info") if (repo_path / n).is_file()),
        None,
    )
    if readme_path is None:
        report.add(
            "HACS-META-030",
            "META",
            "README.md",
            "Missing `README.md` (or information file) at repository root.",
            "Add `README.md` documenting installation, configuration, and usage.",
            DOC_HACS_START,
        )
        return

    text = read_text_safe(readme_path)
    if category in (Category.PLUGIN, Category.THEME):
        has_image = any(
            ("<img" in line or "![" in line) and not any(tok in line for tok in IMAGE_IGNORED_TOKENS)
            for line in text.splitlines()
        )
        if not has_image:
            report.add(
                "HACS-META-031",
                "META",
                readme_path.name,
                f"README for `{category.value}` repository contains no non-badge screenshots/images.",
                "Add at least one preview screenshot (`![Preview](...)`) to `README.md`.",
                DOC_HACS_INCLUDE,
            )

    # Check if HACS/Marketplace installation section ONLY explains custom repository URL addition.
    lower = text.lower()
    install_match = re.search(r"^##\s+.*install[^\n]*$", text, re.MULTILINE | re.IGNORECASE)
    if install_match:
        start = install_match.start()
        next_sec = re.search(r"^##\s+", text[install_match.end() :], re.MULTILINE)
        install_sec = text[start : (install_match.end() + next_sec.start()) if next_sec else len(text)].lower()
        only_custom = "custom repositor" in install_sec and not any(
            phrase in install_sec
            for phrase in ("search for", "default catalog", "hacs store", "marketplace", "open hacs and search", "my.home-assistant.io/redirect/hacs_repository")
        )
        if only_custom and "not in the" not in lower:
            report.add(
                "HACS-META-032",
                "META",
                readme_path.name,
                "Installation section only documents adding a custom repository URL instead of leading with HACS/Marketplace search.",
                "Lead HACS install instructions with searching for the repository in HACS / Marketplace (keep custom repository as a fallback if pre-catalog).",
                DOC_CATALOG,
                line=text[:start].count("\n") + 1,
            )


def _check_category_structure(
    repo_path: Path,
    category: Category,
    hacs_json: dict[str, Any] | None,
    ref: dict[str, set[str]],
    git_slug: str | None,
    report: RepoReport,
) -> None:
    """Validate HACS category-specific file layout and contents."""
    if category == Category.INTEGRATION:
        _check_integration(repo_path, ref, git_slug, report)
    elif category == Category.PLUGIN:
        _check_plugin(repo_path, hacs_json, report)
    elif category == Category.THEME:
        _check_theme(repo_path, hacs_json, report)
    elif category == Category.TEMPLATE:
        _check_template(repo_path, hacs_json, report)
    elif category == Category.APPDAEMON:
        _check_appdaemon(repo_path, report)
    elif category == Category.PYTHON_SCRIPT:
        _check_python_script(repo_path, report)


def _check_plugin(repo_path: Path, hacs_json: dict[str, Any] | None, report: RepoReport) -> None:
    """Validate plugin (dashboard) JS layout."""
    repo_name = repo_path.name
    stripped = repo_name.removeprefix("lovelace-")
    candidates = {
        f"{repo_name}.js",
        f"{stripped}.js",
        f"{repo_name}.umd.js",
        f"{stripped}.umd.js",
        f"{repo_name}-bundle.js",
        f"{stripped}-bundle.js",
    }
    if hacs_json and isinstance(hacs_json.get("filename"), str):
        candidates.add(hacs_json["filename"])

    search_dirs = [repo_path / "dist", repo_path]
    if hacs_json and hacs_json.get("content_in_root"):
        search_dirs = [repo_path]

    found = any((d / name).is_file() for d in search_dirs if d.is_dir() for name in candidates)
    if not found:
        report.add(
            "HACS-META-040",
            "META",
            ".",
            f"Plugin JS entrypoint not found in `dist/` or root (expected one of: {', '.join(sorted(candidates))}).",
            "Place the bundled card JS matching the repository name (or `hacs.json` `filename`) in `dist/` or repo root.",
            "https://hacs.xyz/docs/publish/plugin",
        )


def _check_theme(repo_path: Path, hacs_json: dict[str, Any] | None, report: RepoReport) -> None:
    """Validate theme YAML layout and forbid custom YAML tags."""
    content_in_root = bool(hacs_json and hacs_json.get("content_in_root"))
    theme_dir = repo_path if content_in_root else (repo_path / "themes")
    if not theme_dir.is_dir():
        report.add(
            "HACS-META-041",
            "META",
            "themes",
            "Missing `themes/` directory for theme repository.",
            "Place your theme YAML under `themes/<name>.yaml`.",
            "https://hacs.xyz/docs/publish/theme",
        )
        return
    yaml_files = sorted(list(theme_dir.glob("*.yaml")) + list(theme_dir.glob("*.yml")))
    if not yaml_files:
        report.add(
            "HACS-META-041",
            "META",
            rel_path(repo_path, theme_dir),
            "No theme `.yaml` file found in theme directory.",
            "Add a valid theme YAML file under `themes/`.",
            "https://hacs.xyz/docs/publish/theme",
        )
        return
    if not content_in_root and len(yaml_files) > 1:
        report.add(
            "HACS-META-042",
            "META",
            "themes",
            f"Found {len(yaml_files)} theme YAML files; HACS manages only one theme per repository.",
            "Consolidate into a single `.yaml` file under `themes/`.",
            "https://hacs.xyz/docs/publish/theme",
        )
    for yf in yaml_files:
        raw = read_text_safe(yf)
        if re.search(r"!(?:include|secret|env_var|input|lambda)\b", raw):
            report.add(
                "HACS-META-043",
                "META",
                rel_path(repo_path, yf),
                "Theme YAML contains disallowed custom YAML tag (`!include`/`!secret`/etc.).",
                "Remove custom YAML tags so Marketplace theme validation succeeds.",
                DOC_MP_VALID,
            )
        _, err = read_yaml(yf)
        if err:
            report.add(
                "HACS-META-044",
                "META",
                rel_path(repo_path, yf),
                f"Invalid theme YAML: {err}",
                "Fix YAML syntax errors.",
                DOC_MP_VALID,
            )


def _check_template(repo_path: Path, hacs_json: dict[str, Any] | None, report: RepoReport) -> None:
    """Validate custom template repository layout."""
    filename = hacs_json.get("filename") if hacs_json else None
    if not isinstance(filename, str) or not filename.endswith(".jinja"):
        report.add(
            "HACS-META-045",
            "META",
            "hacs.json",
            "`template` repository must specify a `.jinja` `filename` in `hacs.json`.",
            "Set `\"filename\": \"<name>.jinja\"` in `hacs.json`.",
            "https://hacs.xyz/docs/publish/template",
        )
        return
    target = repo_path / filename
    if not target.is_file() or target.parent != repo_path:
        report.add(
            "HACS-META-046",
            "META",
            filename,
            f"Template file `{filename}` not found directly in repository root.",
            "Place the `.jinja` file in the root of the repository.",
            "https://hacs.xyz/docs/publish/template",
        )
        return
    try:
        raw = target.read_bytes()
        raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as err:
        report.add(
            "HACS-META-047",
            "META",
            filename,
            f"Template file `{filename}` is not valid UTF-8: {err}",
            "Save the `.jinja` file as valid UTF-8.",
            DOC_MP_VALID,
        )
        return
    if len(raw) > MAX_TEMPLATE_BYTES:
        report.add(
            "HACS-META-048",
            "META",
            filename,
            f"Template file `{filename}` exceeds the 5 MiB Marketplace limit.",
            "Keep `.jinja` template files under 5 MiB.",
            DOC_MP_VALID,
        )


def _check_appdaemon(repo_path: Path, report: RepoReport) -> None:
    """Validate AppDaemon repository layout."""
    apps_dir = repo_path / "apps"
    if not apps_dir.is_dir():
        report.add(
            "HACS-META-050",
            "META",
            "apps",
            "Missing `apps/` directory for AppDaemon repository.",
            "Place the app under `apps/<app_name>/`.",
            "https://hacs.xyz/docs/publish/appdaemon",
        )
        return
    subdirs = [p for p in apps_dir.iterdir() if p.is_dir() and not p.name.startswith(".")]
    if len(subdirs) != 1:
        report.add(
            "HACS-META-051",
            "META",
            "apps",
            f"Expected exactly 1 app directory under `apps/`, found {len(subdirs)}.",
            "Keep exactly one app directory per HACS AppDaemon repository.",
            "https://hacs.xyz/docs/publish/appdaemon",
        )
    if subdirs and not any(subdirs[0].glob("*.py")):
        report.add(
            "HACS-META-052",
            "META",
            rel_path(repo_path, subdirs[0]),
            "AppDaemon app directory contains no `.py` files.",
            "Add the AppDaemon Python module inside `apps/<app_name>/`.",
            "https://hacs.xyz/docs/publish/appdaemon",
        )


def _check_python_script(repo_path: Path, report: RepoReport) -> None:
    """Validate python_script repository layout and RestrictedPython imports."""
    ps_dir = repo_path / "python_scripts"
    if not ps_dir.is_dir():
        report.add(
            "HACS-META-055",
            "META",
            "python_scripts",
            "Missing `python_scripts/` directory.",
            "Place the script under `python_scripts/<script_name>.py`.",
            "https://hacs.xyz/docs/publish/python_script",
        )
        return
    py_files = sorted(ps_dir.glob("*.py"))
    if len(py_files) != 1:
        report.add(
            "HACS-META-056",
            "META",
            "python_scripts",
            f"Expected exactly 1 `.py` file under `python_scripts/`, found {len(py_files)}.",
            "Keep exactly one Python script per HACS repository.",
            "https://hacs.xyz/docs/publish/python_script",
        )
    for pf in py_files:
        try:
            tree = ast.parse(read_text_safe(pf))
        except SyntaxError as err:
            report.add(
                "HACS-META-057",
                "META",
                rel_path(repo_path, pf),
                f"Syntax error in python_script: {err}",
                "Fix Python syntax errors.",
                "https://hacs.xyz/docs/publish/python_script",
                line=err.lineno or 1,
            )
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                report.add(
                    "HACS-META-058",
                    "META",
                    rel_path(repo_path, pf),
                    "Home Assistant `python_script` runs in RestrictedPython and forbids `import` statements.",
                    "Remove `import` statements and use HA's built-in `hass`/`data`/`logger` globals.",
                    "https://www.home-assistant.io/integrations/python_script/",
                    line=node.lineno,
                )


def _check_integration(
    repo_path: Path,
    ref: dict[str, set[str]],
    git_slug: str | None,
    report: RepoReport,
) -> None:
    """Validate integration layout, manifest.json, brand images, translations, icons, and services."""
    int_dir, all_dirs = find_integration_dir(repo_path)
    if int_dir is None:
        report.add(
            "HACS-META-060",
            "META",
            "custom_components",
            "Missing `custom_components/<domain>/` directory (or `content_in_root: true` with `manifest.json`).",
            "Place integration files inside `custom_components/<domain>/`.",
            "https://hacs.xyz/docs/publish/integration",
        )
        return
    if len(all_dirs) > 1:
        report.add(
            "HACS-META-061",
            "META",
            "custom_components",
            f"Found {len(all_dirs)} directories under `custom_components/`; HACS allows only one integration per repo.",
            "Keep only one integration directory under `custom_components/`.",
            "https://hacs.xyz/docs/publish/integration",
        )

    if (int_dir / ".gitignore").is_file():
        report.add(
            "HACS-META-062",
            "META",
            rel_path(repo_path, int_dir / ".gitignore"),
            "`.gitignore` must not be placed inside the integration directory.",
            "Move ignore rules to the repository root `.gitignore`.",
            "https://developers.home-assistant.io/docs/core/pr_review_guide",
        )

    manifest = _check_manifest(repo_path, int_dir, ref, git_slug, report)
    _check_brand_images(repo_path, int_dir, report)
    _check_translations(repo_path, int_dir, report)
    _check_icons_json(repo_path, int_dir, report)
    _check_services_yaml(repo_path, int_dir, report)

    if isinstance(manifest, dict):
        cf_path = int_dir / "config_flow.py"
        if manifest.get("config_flow") and not cf_path.is_file():
            report.add(
                "HACS-META-076",
                "META",
                rel_path(repo_path, cf_path),
                "`manifest.json` sets `config_flow: true` but `config_flow.py` is missing.",
                "Add `config_flow.py` implementing the integration's config flow.",
                DOC_MANIFEST,
            )
        if cf_path.is_file():
            cf_src = read_text_safe(cf_path)
            for key in DISCOVERY_KEYS:
                if key in manifest and f"async_step_{key}" not in cf_src:
                    report.add(
                        "HACS-META-077",
                        "META",
                        rel_path(repo_path, cf_path),
                        f"`manifest.json` defines `{key}` discovery but `config_flow.py` lacks `async_step_{key}`.",
                        f"Implement `async_step_{key}` in `config_flow.py`.",
                        DOC_MANIFEST,
                    )
            if "zeroconf" in manifest and isinstance(manifest["zeroconf"], list):
                for entry in manifest["zeroconf"]:
                    props = entry.get("properties") if isinstance(entry, dict) else None
                    if isinstance(props, dict):
                        for pk, pv in props.items():
                            if isinstance(pv, str) and pv != pv.lower():
                                report.add(
                                    "HACS-META-078",
                                    "META",
                                    rel_path(repo_path, int_dir / "manifest.json"),
                                    f"`zeroconf` property `{pk}` value `{pv}` must be lowercase.",
                                    "Lowercase all `zeroconf.properties` values in `manifest.json`.",
                                    DOC_MANIFEST,
                                )


def _check_manifest(
    repo_path: Path,
    int_dir: Path,
    ref: dict[str, set[str]],
    git_slug: str | None,
    report: RepoReport,
) -> dict[str, Any] | None:
    """Validate integration manifest.json thoroughly."""
    manifest_path = int_dir / "manifest.json"
    rel_m = rel_path(repo_path, manifest_path)
    if not manifest_path.is_file():
        report.add(
            "HACS-META-063",
            "META",
            rel_m,
            "Missing required `manifest.json` inside integration directory.",
            "Add a valid `manifest.json`.",
            DOC_MANIFEST,
        )
        return None

    manifest, err = read_json(manifest_path)
    if err or not isinstance(manifest, dict):
        report.add(
            "HACS-META-064",
            "META",
            rel_m,
            f"Invalid JSON in `manifest.json`: {err or 'must be an object'}.",
            "Fix JSON syntax in `manifest.json`.",
            DOC_MANIFEST,
        )
        return None

    required = ("domain", "name", "version", "codeowners", "documentation", "issue_tracker", "iot_class", "integration_type")
    for key in required:
        if key not in manifest or manifest[key] in (None, "", []):
            report.add(
                "HACS-META-065",
                "META",
                rel_m,
                f"`manifest.json` is missing required key `{key}`.",
                f"Add a valid `{key}` field to `manifest.json`.",
                DOC_MANIFEST,
            )

    domain = manifest.get("domain")
    if isinstance(domain, str):
        if not DOMAIN_RE.match(domain):
            report.add(
                "HACS-META-066",
                "META",
                rel_m,
                f"`domain` value `{domain}` violates `[a-z0-9_-]+` Marketplace format.",
                "Use only lowercase letters, digits, underscores, and hyphens in `domain`.",
                DOC_MP_VALID,
            )
        if int_dir != repo_path and domain != int_dir.name:
            report.add(
                "HACS-META-067",
                "META",
                rel_m,
                f"`domain` (`{domain}`) does not match folder name (`{int_dir.name}`).",
                "Rename the folder or `domain` so they match exactly.",
                DOC_MANIFEST,
            )
        if domain in ref["core_domains"]:
            report.add(
                "HACS-META-068",
                "META",
                rel_m,
                f"`domain` (`{domain}`) conflicts with an existing or upcoming Home Assistant Core integration.",
                "Rename your custom integration domain to avoid colliding with Core.",
                DOC_HACS_INCLUDE,
            )

    version = manifest.get("version")
    if isinstance(version, str) and not VERSION_RE.match(version):
        report.add(
            "HACS-META-069",
            "META",
            rel_m,
            f"`version` (`{version}`) is not a valid SemVer/CalVer AwesomeVersion.",
            "Use a version such as `1.0.0` or `2026.12.0`.",
            DOC_MANIFEST,
        )

    codeowners = manifest.get("codeowners")
    if isinstance(codeowners, list):
        for co in codeowners:
            if not isinstance(co, str) or not CODEOWNER_RE.match(co):
                report.add(
                    "HACS-META-070",
                    "META",
                    rel_m,
                    f"Invalid codeowner entry `{co}` (must be `@github-handle`).",
                    "Use valid `@username` GitHub handles in `codeowners`.",
                    DOC_MANIFEST,
                )

    iot_class = manifest.get("iot_class")
    if isinstance(iot_class, str) and iot_class not in VALID_IOT_CLASSES:
        report.add(
            "HACS-META-071",
            "META",
            rel_m,
            f"Invalid `iot_class` `{iot_class}`.",
            f"Choose one of: {', '.join(sorted(VALID_IOT_CLASSES))}.",
            DOC_MANIFEST,
        )

    int_type = manifest.get("integration_type")
    if isinstance(int_type, str) and int_type not in VALID_INTEGRATION_TYPES:
        report.add(
            "HACS-META-072",
            "META",
            rel_m,
            f"Invalid `integration_type` `{int_type}`.",
            f"Choose one of: {', '.join(sorted(VALID_INTEGRATION_TYPES))}.",
            DOC_MANIFEST,
        )

    for url_key in ("documentation", "issue_tracker"):
        url_val = manifest.get(url_key)
        if not isinstance(url_val, str):
            continue
        parsed = urlparse(url_val)
        if parsed.scheme != "https" or not parsed.netloc:
            report.add(
                "HACS-META-073",
                "META",
                rel_m,
                f"`manifest.json` `{url_key}` (`{url_val}`) must be a valid `https://` URL.",
                f"Update `{url_key}` to a full `https://` URL.",
                DOC_MANIFEST,
            )
        elif git_slug and parsed.netloc.lower() == "github.com":
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) >= 2 and f"{parts[0]}/{parts[1]}".lower() != git_slug.lower():
                report.add(
                    "HACS-META-073",
                    "META",
                    rel_m,
                    f"`manifest.json` `{url_key}` points to `{parts[0]}/{parts[1]}`, not this repository (`{git_slug}`).",
                    f"Point `{url_key}` to `https://github.com/{git_slug}`"
                    + ("/issues" if url_key == "issue_tracker" else "")
                    + ".",
                    DOC_MANIFEST,
                )

    if manifest.get("import_executor") is False:
        report.add(
            "HACS-META-074",
            "META",
            rel_m,
            "`import_executor: false` disables HA's non-blocking import executor.",
            "Remove `import_executor: false` from `manifest.json`.",
            DOC_MANIFEST,
        )

    if isinstance(manifest.get("dependencies"), list) and "configurator" in manifest["dependencies"]:
        report.add(
            "HACS-DEP-025",
            "DEP",
            rel_m,
            "`configurator` dependency is deprecated in HA 2026.9 (removed 2027.10).",
            "Migrate configuration UI to `ConfigFlow` and remove `configurator` from `dependencies`.",
            "https://developers.home-assistant.io/blog/2026/08/31/deprecate-configurator",
        )

    # 2026 HACS/Marketplace `categories` & `connectivity` validation.
    if "categories" not in manifest:
        report.add(
            "HACS-META-075",
            "META",
            rel_m,
            "`manifest.json` is missing the `categories` key (HACS warns now; Marketplace uses it for store discovery).",
            "Add 1-3 valid categories from https://contributors.home-assistant.io/core/integrations/categories/.",
            "https://contributors.home-assistant.io/marketplace/reference/validation/",
        )
    else:
        cats = manifest["categories"]
        if not isinstance(cats, list) or not (1 <= len(cats) <= 3):
            report.add(
                "HACS-META-075",
                "META",
                rel_m,
                "`manifest.json` `categories` must be a list of 1 to 3 strings.",
                "Set 1-3 valid integration categories.",
                DOC_MP_VALID,
            )
        else:
            seen: set[str] = set()
            for c in cats:
                if not isinstance(c, str) or c not in ref["integration_categories"]:
                    report.add(
                        "HACS-META-075",
                        "META",
                        rel_m,
                        f"Unknown integration category `{c}` in `manifest.json`.",
                        "Use only official categories listed in HACS `INTEGRATION_CATEGORIES`.",
                        DOC_MP_VALID,
                    )
                elif c in seen:
                    report.add(
                        "HACS-META-075",
                        "META",
                        rel_m,
                        f"Duplicate integration category `{c}` in `manifest.json`.",
                        "Remove duplicate category entries.",
                        DOC_MP_VALID,
                    )
                seen.add(c)

    if "connectivity" in manifest:
        conns = manifest["connectivity"]
        if not isinstance(conns, list) or not conns:
            report.add(
                "HACS-META-075",
                "META",
                rel_m,
                "`manifest.json` `connectivity` must be a non-empty list of strings.",
                "Remove `connectivity` or list valid connectivity values.",
                DOC_MP_VALID,
            )
        else:
            for conn in conns:
                if not isinstance(conn, str) or conn not in ref["integration_connectivity"]:
                    report.add(
                        "HACS-META-075",
                        "META",
                        rel_m,
                        f"Unknown integration connectivity value `{conn}` in `manifest.json`.",
                        "Use only values in HACS `INTEGRATION_CONNECTIVITY`.",
                        DOC_MP_VALID,
                    )

    return manifest


def _png_size(path: Path) -> tuple[int, int] | None:
    """Read PNG dimensions from IHDR header."""
    try:
        header = path.read_bytes()[:33]
    except OSError:
        return None
    if len(header) < 33 or header[:8] != PNG_SIGNATURE or header[8:16] != IHDR_START:
        return None
    w, h = struct.unpack(">II", header[16:24])
    return w, h


def _served_brand(images: dict[str, Path], name: str) -> Path | None:
    """Return which file HA serves for a given brand asset name."""
    for candidate in (name, *BRAND_FALLBACKS.get(name, [])):
        if candidate in images:
            return images[candidate]
    return None


def _check_brand_images(repo_path: Path, int_dir: Path, report: RepoReport) -> None:
    """Mirror hassfest brand_images.py rules as strict errors."""
    brand_dir = int_dir / "brand"
    rel_b = rel_path(repo_path, brand_dir)
    if not brand_dir.is_dir():
        report.add(
            "HACS-BRAND-001",
            "BRAND",
            rel_b,
            "Missing `brand/` directory with at least `icon.png` (256x256).",
            "Add `brand/icon.png` (256x256 PNG) inside the integration directory.",
            DOC_BRANDS,
        )
        return

    images: dict[str, Path] = {}
    for item in sorted(brand_dir.iterdir()):
        if item.is_file():
            images[item.name] = item
        else:
            report.add(
                "HACS-BRAND-002",
                "BRAND",
                rel_path(repo_path, item),
                f"`brand/{item.name}` is not a regular file.",
                "Remove subdirectories from `brand/`.",
                DOC_BRANDS,
            )

    if "icon.png" not in images:
        report.add(
            "HACS-BRAND-001",
            "BRAND",
            rel_b,
            "Missing required `brand/icon.png`.",
            "Add a 256x256 PNG `brand/icon.png`.",
            DOC_BRANDS,
        )

    for extra in sorted(set(images) - ALLOWED_BRAND_IMAGES):
        report.add(
            "HACS-BRAND-003",
            "BRAND",
            rel_path(repo_path, images[extra]),
            f"`brand/{extra}` is not a brand image filename used by Home Assistant.",
            f"Keep only: {', '.join(sorted(ALLOWED_BRAND_IMAGES))}.",
            DOC_BRANDS,
        )

    for name in sorted(set(images) & ALLOWED_BRAND_IMAGES):
        img_path = images[name]
        size = _png_size(img_path)
        if size is None:
            report.add(
                "HACS-BRAND-004",
                "BRAND",
                rel_path(repo_path, img_path),
                f"`brand/{name}` is not a valid PNG image.",
                "Re-export the file as a valid PNG.",
                DOC_BRANDS,
            )
            continue

        base = name.removeprefix("dark_")
        if base in BRAND_ICON_SIZES:
            expected = BRAND_ICON_SIZES[base]
            if size != (expected, expected):
                report.add(
                    "HACS-BRAND-005",
                    "BRAND",
                    rel_path(repo_path, img_path),
                    f"`brand/{name}` is {size[0]}x{size[1]}, must be {expected}x{expected}.",
                    f"Resize `brand/{name}` to {expected}x{expected} pixels.",
                    DOC_BRANDS,
                )
        else:
            low, high = BRAND_LOGO_SHORT_SIDE[base]
            if not (low <= min(size) <= high):
                report.add(
                    "HACS-BRAND-005",
                    "BRAND",
                    rel_path(repo_path, img_path),
                    f"`brand/{name}` is {size[0]}x{size[1]}; shortest side must be {low}-{high} px.",
                    f"Resize `brand/{name}` so its shortest side is between {low} and {high} pixels.",
                    DOC_BRANDS,
                )

        if name.endswith("@2x.png"):
            normal = name.replace("@2x.png", ".png")
            if normal not in images:
                report.add(
                    "HACS-BRAND-006",
                    "BRAND",
                    rel_path(repo_path, img_path),
                    f"`brand/{name}` requires companion `{normal}`.",
                    f"Add `brand/{normal}` or remove `brand/{name}`.",
                    DOC_BRANDS,
                )

        fallback = next((fb for fb in BRAND_FALLBACKS.get(name, []) if fb in images), None)
        if fallback and images[fallback].read_bytes() == img_path.read_bytes():
            if name.replace(".png", "@2x.png") not in images:
                remaining = {k: v for k, v in images.items() if k != name}
                identical = True
                for other in sorted(ALLOWED_BRAND_IMAGES):
                    before = _served_brand(images, other)
                    after = _served_brand(remaining, other)
                    if before and after and before.read_bytes() != after.read_bytes():
                        identical = False
                        break
                if identical:
                    report.add(
                        "HACS-BRAND-007",
                        "BRAND",
                        rel_path(repo_path, img_path),
                        f"`brand/{name}` is byte-identical to fallback `brand/{fallback}`.",
                        f"Remove redundant `brand/{name}` (hassfest warning / HACS review blocker).",
                        DOC_BRANDS,
                    )


def _walk_translation_strings(obj: Any, path_prefix: str) -> list[tuple[str, str]]:
    """Yield (dotted_key, string_value) pairs for all leaf strings in translation JSON."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{path_prefix}.{k}" if path_prefix else str(k)
            out.extend(_walk_translation_strings(v, key_path))
    elif isinstance(obj, str):
        out.append((path_prefix, obj))
    return out


def _check_translations(repo_path: Path, int_dir: Path, report: RepoReport) -> None:
    """Validate translations/ files, placeholders, references, and legacy paths."""
    if (int_dir / ".translations").is_dir():
        report.add(
            "HACS-TRANS-001",
            "TRANS",
            rel_path(repo_path, int_dir / ".translations"),
            "Legacy `.translations/` directory is unsupported; use `translations/`.",
            "Rename `.translations/` to `translations/`.",
            DOC_TRANS,
        )

    for legacy in sorted(int_dir.glob("strings.*.json")):
        report.add(
            "HACS-TRANS-002",
            "TRANS",
            rel_path(repo_path, legacy),
            f"Legacy per-platform translation file `{legacy.name}` was removed in HA 2024.5.",
            "Use `translation_key` on entities and consolidate into `translations/en.json`.",
            "https://developers.home-assistant.io/blog/2024/03/05/platform_entity_translations_deprecation",
        )

    trans_dir = int_dir / "translations"
    en_path = trans_dir / "en.json"
    needs_trans = (int_dir / "config_flow.py").is_file() or (int_dir / "services.yaml").is_file()
    if needs_trans and not en_path.is_file():
        report.add(
            "HACS-TRANS-003",
            "TRANS",
            rel_path(repo_path, en_path),
            "Missing `translations/en.json` (custom integrations require `translations/en.json`, not `strings.json`).",
            "Provide complete English strings in `translations/en.json`.",
            DOC_TRANS,
        )

    en_data: dict[str, Any] | None = None
    if trans_dir.is_dir():
        for jf in sorted(trans_dir.glob("*.json")):
            rel_jf = rel_path(repo_path, jf)
            data, err = read_json(jf)
            if err or not isinstance(data, dict):
                report.add(
                    "HACS-TRANS-004",
                    "TRANS",
                    rel_jf,
                    f"Invalid translation JSON: {err or 'must be an object'}.",
                    "Fix JSON syntax errors.",
                    DOC_TRANS,
                )
                continue
            if jf.name == "en.json":
                en_data = data
            for key_path, val in _walk_translation_strings(data, ""):
                if REF_KEY_RE.search(val):
                    report.add(
                        "HACS-TRANS-005",
                        "TRANS",
                        rel_jf,
                        f"Translation key `{key_path}` contains unexpanded `[%key:...%]` reference (unsupported in custom integrations).",
                        "Replace `[%key:...%]` with the full literal translated string.",
                        DOC_TRANS,
                    )
                if HTML_TAG_RE.search(val):
                    report.add(
                        "HACS-TRANS-006",
                        "TRANS",
                        rel_jf,
                        f"Translation key `{key_path}` contains HTML markup.",
                        "Remove HTML tags from translation strings.",
                        DOC_TRANS,
                    )
                if PLACEHOLDER_SINGLE_QUOTE_RE.search(val):
                    report.add(
                        "HACS-TRANS-007",
                        "TRANS",
                        rel_jf,
                        f"Translation key `{key_path}` wraps a placeholder in single quotes (`'{{...}}'`).",
                        "Remove single quotes around `{placeholder}`.",
                        DOC_TRANS,
                    )
                for ph in INVALID_PLACEHOLDER_RE.findall(val):
                    if not ph.isidentifier():
                        report.add(
                            "HACS-TRANS-008",
                            "TRANS",
                            rel_jf,
                            f"Translation key `{key_path}` contains invalid placeholder `{{{ph}}}`.",
                            "Use valid Python identifier placeholder names (`[a-zA-Z_][a-zA-Z0-9_]*`).",
                            DOC_TRANS,
                        )
                if val != val.strip():
                    report.add(
                        "HACS-TRANS-009",
                        "TRANS",
                        rel_jf,
                        f"Translation key `{key_path}` has leading or trailing whitespace.",
                        "Trim leading and trailing spaces.",
                        DOC_TRANS,
                    )

    strings_path = int_dir / "strings.json"
    if strings_path.is_file() and en_data is not None:
        strings_data, err = read_json(strings_path)
        if err is None and isinstance(strings_data, dict) and strings_data != en_data:
            report.add(
                "HACS-TRANS-010",
                "TRANS",
                rel_path(repo_path, strings_path),
                "`strings.json` diverges from `translations/en.json`.",
                "Remove `strings.json` (custom integrations only use `translations/en.json`) or keep them identical.",
                DOC_TRANS,
            )


def _check_icons_json(repo_path: Path, int_dir: Path, report: RepoReport) -> None:
    """Validate icons.json schema (including 2025.9 service icon dict schema)."""
    icons_path = int_dir / "icons.json"
    if not icons_path.is_file():
        return
    rel_i = rel_path(repo_path, icons_path)
    data, err = read_json(icons_path)
    if err or not isinstance(data, dict):
        report.add(
            "HACS-TRANS-015",
            "TRANS",
            rel_i,
            f"Invalid `icons.json`: {err or 'must be an object'}.",
            "Fix JSON syntax in `icons.json`.",
            "https://developers.home-assistant.io/docs/core/integration-quality-scale/rules/icon-translations",
        )
        return

    services = data.get("services")
    if isinstance(services, dict):
        for svc, val in services.items():
            if isinstance(val, str):
                report.add(
                    "HACS-DEP-026",
                    "DEP",
                    rel_i,
                    f"`icons.json` `services.{svc}` uses removed flat string format (removed HA 2025.9).",
                    f'Change to `{{"service": "{val}"}}`.',
                    "https://developers.home-assistant.io/blog/2024/08/27/changed-icon-translations-schema",
                )

    for key_path, val in _walk_translation_strings(data, ""):
        if not val.startswith("mdi:"):
            report.add(
                "HACS-TRANS-016",
                "TRANS",
                rel_i,
                f"`icons.json` key `{key_path}` icon `{val}` must start with `mdi:`.",
                "Use a valid Material Design Icon (`mdi:...`).",
                "https://developers.home-assistant.io/docs/core/integration-quality-scale/rules/icon-translations",
            )


def _check_services_yaml(repo_path: Path, int_dir: Path, report: RepoReport) -> None:
    """Validate services.yaml against HA schema & translation parity."""
    svc_path = int_dir / "services.yaml"
    if not svc_path.is_file():
        return
    rel_s = rel_path(repo_path, svc_path)
    data, err = read_yaml(svc_path)
    if err or not isinstance(data, dict) or "_raw" in data:
        if err:
            report.add(
                "HACS-TRANS-020",
                "TRANS",
                rel_s,
                f"Invalid `services.yaml`: {err}",
                "Fix YAML syntax errors.",
                "https://developers.home-assistant.io/docs/dev_101_services",
            )
        return

    en_data, _ = read_json(int_dir / "translations" / "en.json")
    en_services = en_data.get("services", {}) if isinstance(en_data, dict) else {}

    for svc_name, spec in data.items():
        if not isinstance(spec, dict):
            continue
        if "target" in spec:
            fields = spec.get("fields")
            if isinstance(fields, dict) and "entity_id" in fields:
                report.add(
                    "HACS-TRANS-021",
                    "TRANS",
                    rel_s,
                    f"Service `{svc_name}` defines both `target` and `fields.entity_id`.",
                    "Remove `entity_id` from `fields` when using `target`.",
                    "https://developers.home-assistant.io/docs/dev_101_services",
                )
            target = spec.get("target")
            if isinstance(target, dict) and "device" in target and isinstance(target.get("device"), list):
                report.add(
                    "HACS-DEP-027",
                    "DEP",
                    rel_s,
                    f"Service `{svc_name}` uses removed `device` filter on `target` selector (HA 2026.11).",
                    "Remove the `device` filter from the target selector.",
                    "https://developers.home-assistant.io/blog/2025/10/14/device-filter-removed-from-target-selector",
                )
        fields = spec.get("fields")
        if isinstance(fields, dict):
            for fname, fspec in fields.items():
                sel = fspec.get("selector") if isinstance(fspec, dict) else None
                tgt_sel = sel.get("target") if isinstance(sel, dict) else None
                if isinstance(tgt_sel, dict) and "device" in tgt_sel:
                    report.add(
                        "HACS-DEP-027",
                        "DEP",
                        rel_s,
                        f"Service `{svc_name}` field `{fname}` uses removed `device` filter in target selector (HA 2026.11).",
                        "Remove the `device` filter from the target selector.",
                        "https://developers.home-assistant.io/blog/2025/10/14/device-filter-removed-from-target-selector",
                    )
        if en_data is not None and svc_name not in en_services:
            report.add(
                "HACS-TRANS-022",
                "TRANS",
                rel_s,
                f"Service `{svc_name}` is missing a translation entry under `services.{svc_name}` in `translations/en.json`.",
                f"Add `services.{svc_name}` (`name`, `description`, `fields`) to `translations/en.json`.",
                DOC_TRANS,
            )


def _check_workflows(repo_path: Path, category: Category, report: RepoReport) -> None:
    """Validate GitHub Actions workflows for security & required HACS/hassfest checks."""
    wf_dir = repo_path / ".github" / "workflows"
    if not wf_dir.is_dir():
        report.add(
            "HACS-WF-001",
            "WF",
            ".github/workflows",
            "Missing `.github/workflows/` directory (no automated HACS/hassfest/CI checks).",
            "Add `hacs.yaml`, `hassfest.yaml` (integrations), and `ci.yaml` workflows.",
            DOC_HACS_INCLUDE,
        )
        return

    wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    has_hacs = False
    has_hassfest = False

    for wf in wf_files:
        rel_w = rel_path(repo_path, wf)
        text = read_text_safe(wf)
        lines = text.splitlines()

        if "hacs-common.yaml@" in text:
            has_hacs = True
            has_hassfest = True

        if "hacs/action" in text:
            has_hacs = True
            # Detect forbidden `ignore:` input passed to hacs/action.
            for idx, line in enumerate(lines, start=1):
                if re.match(r"^\s*ignore\s*:\s*\S+", line):
                    # Check if within 12 lines after hacs/action.
                    window = "\n".join(lines[max(0, idx - 12) : idx])
                    if "hacs/action" in window:
                        report.add(
                            "HACS-WF-002",
                            "WF",
                            rel_w,
                            "`hacs/action` uses `ignore:` which is forbidden for HACS default catalog inclusion.",
                            "Remove the `ignore:` input and fix the underlying validation issue.",
                            DOC_CATALOG,
                            line=idx,
                        )

        if "home-assistant/actions/hassfest" in text:
            has_hassfest = True

        # Detect ruff --fix masking CI lint errors.
        for idx, line in enumerate(lines, start=1):
            if "ruff check" in line and "--fix" in line:
                report.add(
                    "HACS-WF-003",
                    "WF",
                    rel_w,
                    "CI runs `ruff check --fix`, which auto-modifies files and can mask lint failures.",
                    "Use `ruff check .` (read-only) in CI workflows.",
                    DOC_SEC_REVIEW,
                    line=idx,
                )

        # Detect untrusted `${{ github.event.* }}` interpolation inside `run:` blocks.
        in_run = False
        run_indent = 0
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if re.match(r"^(?:-\s+)?run\s*:", stripped):
                in_run = True
                run_indent = indent + (len(stripped) - len(stripped.removeprefix("- ").lstrip()))
                if match := UNTRUSTED_GHA_EXPR_RE.search(line):
                    report.add(
                        "HACS-WF-004",
                        "WF",
                        rel_w,
                        f"Untrusted GitHub expression `{match.group(0)}` interpolated directly inside `run:` (script injection risk).",
                        "Pass untrusted values via `env:` and reference them as quoted shell variables.",
                        DOC_SEC_REVIEW,
                        line=idx,
                    )
                if not stripped.rstrip().endswith(("|", ">", "|-", ">-")):
                    in_run = False
                continue
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif match := UNTRUSTED_GHA_EXPR_RE.search(line):
                    report.add(
                        "HACS-WF-004",
                        "WF",
                        rel_w,
                        f"Untrusted GitHub expression `{match.group(0)}` interpolated directly inside `run:` (script injection risk).",
                        "Pass untrusted values via `env:` and reference them as quoted shell variables.",
                        DOC_SEC_REVIEW,
                        line=idx,
                    )

        # Detect legacy Node.js 20 official action majors.
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if action_match := USES_ACTION_MAJOR_RE.search(line):
                action_name = action_match.group(1)
                action_major = int(action_match.group(2))
                if action_name in NODE24_MIN_ACTION_MAJORS:
                    min_major, recommended = NODE24_MIN_ACTION_MAJORS[action_name]
                    if action_major < min_major:
                        report.add(
                            "HACS-WF-007",
                            "WF",
                            rel_w,
                            f"`{action_name}@v{action_major}` targets deprecated Node.js 20 (minimum Node.js 24 major is `v{min_major}`).",
                            f"Upgrade to `{action_name}@{recommended}`.",
                            "https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/",
                            line=idx,
                            severity=Severity.WARNING,
                        )

    if not has_hacs:
        report.add(
            "HACS-WF-005",
            "WF",
            ".github/workflows",
            "No GitHub Actions workflow runs `hacs/action`.",
            "Add a workflow invoking `hacs/action@main` with the proper `category`.",
            "https://hacs.xyz/docs/publish/action",
        )
    if category == Category.INTEGRATION and not has_hassfest:
        report.add(
            "HACS-WF-006",
            "WF",
            ".github/workflows",
            "No GitHub Actions workflow runs `home-assistant/actions/hassfest@master`.",
            "Add a `hassfest.yaml` workflow for integration validation.",
            DOC_HACS_INCLUDE,
        )
