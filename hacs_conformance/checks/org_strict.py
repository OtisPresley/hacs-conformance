"""Strict internal & cross-repository consistency checks (`--profile strict`)."""

from __future__ import annotations

import os
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

from ..models import Category, RepoReport, Severity, SuiteReport
from ..utils import (
    find_integration_dir,
    get_git_remote_slug,
    read_json,
    read_text_safe,
    rel_path,
)

DOC_STD = "https://developers.home-assistant.io/docs/internationalization/custom_integration"
DOC_REPO = "https://hacs.xyz/docs/publish/start"

REQUIRED_ROOT_FILES = ("ruff.toml", "CHANGELOG.md", "LICENSE", "README.md", "hacs.json")

# Semantic heading groups used strictly to compare naming consistency across
# multiple repositories when 2+ repos are scanned together. Single-repo scans
# never enforce any specific wording or emoji style.
SEMANTIC_H2_GROUPS: dict[str, frozenset[str]] = {
    "toc": frozenset({"table of contents", "contents"}),
    "highlights": frozenset({"core highlights", "highlights", "key features", "features"}),
    "requirements": frozenset({"requirements", "prerequisites"}),
    "installation": frozenset({"installation", "install", "getting started"}),
    "documentation": frozenset({"documentation", "documentation & wiki", "docs", "wiki"}),
    "lovelace_card": frozenset({"companion lovelace card", "lovelace card", "companion card", "studio ui", "studio ui & lovelace card"}),
    "services": frozenset({"services", "services reference", "service reference"}),
    "troubleshooting": frozenset({"troubleshooting", "troubleshooting & support", "support"}),
    "community": frozenset({"community & project links", "community", "project links"}),
}

SEMANTIC_H3_GROUPS: dict[str, frozenset[str]] = {
    "hacs_install": frozenset({"hacs (recommended)", "hacs", "install via hacs"}),
    "manual_install": frozenset({"manual install", "manual installation", "manual"}),
}

CORE_H2_GROUPS: tuple[str, ...] = (
    "toc",
    "highlights",
    "requirements",
    "installation",
    "documentation",
    "troubleshooting",
    "community",
)

BADGE_CATEGORY_PATTERNS: tuple[tuple[str, re.Pattern[str], bool], ...] = (
    ("home_assistant", re.compile(r"home-assistant|Home%20Assistant", re.I), False),
    ("hacs", re.compile(r"badge/HACS-"), False),
    ("analytics", re.compile(r"analytics\.home-assistant\.io/custom_integrations\.json"), True),
    ("license", re.compile(r"badge/License-"), False),
    ("ci", re.compile(r"actions/workflow/status/"), False),
)

SUPPORT_FOOTER_RE = re.compile(
    r"github\.com/sponsors/|buymeacoffee\.com/|paypal\.me/|ko-fi\.com/",
    re.I,
)
MD_IMAGE_RE = re.compile(r"""!\[[^\]]*\]\(\s*([^)\s]+)(?:\s+["'][^"']*["'])?\s*\)""")
HTML_IMAGE_RE = re.compile(r"""<img\b[^>]*\bsrc=["']([^"']+)["']""", re.I)

VERSION_CONST_RE = re.compile(r"""^(?:INTEGRATION_VERSION|CARD_VERSION)\s*=\s*["']([^"']+)["']""", re.MULTILINE)
CHANGELOG_VER_RE = re.compile(r"""^##\s+\[?v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)\]?""", re.MULTILINE)
WIKI_URL_RE = re.compile(r"https://github\.com/[^/\s]+/([^/\s]+)/wiki/([^/\s)#?]+)")
JS_CARD_VER_RE = re.compile(r"""CARD_VERSION\s*=\s*["']([^"']+)["']""")
BADGE_ANALYTICS_RE = re.compile(r"""query=\$\.([A-Za-z0-9_-]+)\.total""")
BADGE_WF_RE = re.compile(r"""github\.com/([^/\s]+)/([^/\s]+)/actions/workflows/([^/\s?#)]+)""")
TOC_LINK_RE = re.compile(r"""\[[^\]]+\]\(#([^)\s]+)\)""")
WIKI_LINK_RE = re.compile(r"""\[[^\]]+\]\(([^)#\s]+)\)""")


def _flatten_keys(obj: Any, prefix: str = "") -> set[str]:
    """Return dotted leaf-key paths for a JSON object."""
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            nxt = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                keys.update(_flatten_keys(v, nxt))
            else:
                keys.add(nxt)
    return keys


def _has_leading_emoji(text: str) -> bool:
    """Return True if heading text begins with a non-ASCII symbol/emoji."""
    stripped = text.strip()
    return bool(stripped) and ord(stripped[0]) >= 128


def _strip_leading_emoji(text: str) -> str:
    """Strip leading emoji, variation selectors, and symbol characters from a heading."""
    idx = 0
    s = text.strip()
    while idx < len(s):
        ch = s[idx]
        if ord(ch) < 128 and (ch.isalnum() or ch in ("'", '"', "(", "[")):
            break
        cat = unicodedata.category(ch)
        if ord(ch) >= 128 and cat[0] == "L":
            break
        idx += 1
    return s[idx:].strip()


def _parse_readme_headings(text: str) -> tuple[list[tuple[int, str, str]], set[str], bool]:
    """Return (headings, valid_anchor_slugs, unclosed_fence) ignoring fenced code blocks."""
    in_fence = False
    headings: list[tuple[int, str, str]] = []
    valid_slugs: set[str] = set()
    for idx, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if re.match(r"^#{1,6}\s+", line):
            level_str, rest = line.split(" ", 1)
            heading_text = rest.strip()
            headings.append((idx, level_str, heading_text))
            valid_slugs.update(_github_heading_slugs(heading_text))
    return headings, valid_slugs, in_fence


def _github_heading_slugs(heading: str) -> set[str]:
    """Return accepted GitHub-style heading anchor slugs for `heading`.

    GitHub strips punctuation/symbols (including emoji), lowercases, and turns
    spaces into hyphens (preserving consecutive hyphens from removed characters
    and allowing optional variation selector `\ufe0f` in raw ToC links).
    """
    raw = heading.strip().lower()
    cleaned_chars: list[str] = []
    cleaned_with_vs: list[str] = []
    for ch in raw:
        cat = unicodedata.category(ch)
        if ch == "\ufe0f":
            cleaned_with_vs.append(ch)
            continue
        if ch in (" ", "-"):
            cleaned_chars.append(ch)
            cleaned_with_vs.append(ch)
        elif cat[0] in ("L", "N") or ch == "_":
            cleaned_chars.append(ch)
            cleaned_with_vs.append(ch)
    slug_no_vs = "".join(cleaned_chars).replace(" ", "-")
    slug_with_vs = "".join(cleaned_with_vs).replace(" ", "-")
    slug_stripped = slug_no_vs.strip("-")
    return {slug_no_vs, slug_with_vs, slug_stripped}


def run(
    repo_path: Path,
    category: Category,
    report: RepoReport,
    *,
    wiki_path: Path | None = None,
) -> None:
    """Run strict internal consistency checks for a single repository."""
    int_dir, _ = find_integration_dir(repo_path) if category == Category.INTEGRATION else (None, [])
    manifest: dict[str, Any] = {}
    if int_dir:
        mdata, _ = read_json(int_dir / "manifest.json")
        if isinstance(mdata, dict):
            manifest = mdata

    _check_translations_policy(repo_path, int_dir, report)
    _check_repo_tooling(repo_path, report)
    _check_ci_workflow(repo_path, report)
    _check_github_dir_hygiene(repo_path, report)
    _check_version_sync(repo_path, int_dir, manifest, report)
    _check_hacs_json_minimal(repo_path, report)
    _check_readme_uniformity(repo_path, manifest, report)
    if category == Category.INTEGRATION:
        _check_wiki_uniformity(repo_path, wiki_path, report)


def _check_translations_policy(repo_path: Path, int_dir: Path | None, report: RepoReport) -> None:
    """Enforce `translations/`-only policy (no `strings.json`) and multi-locale key parity."""
    if not int_dir:
        return
    strings_path = int_dir / "strings.json"
    if strings_path.is_file():
        report.add(
            "HACS-ORG-001",
            "ORG",
            rel_path(repo_path, strings_path),
            "Redundant `strings.json` found; standardize on `translations/` only.",
            "Remove `strings.json` and maintain all English strings in `translations/en.json`.",
            DOC_STD,
        )

    trans_dir = int_dir / "translations"
    en_path = trans_dir / "en.json"
    if not trans_dir.is_dir() or not en_path.is_file():
        return
    en_data, err = read_json(en_path)
    if err or not isinstance(en_data, dict):
        return
    en_keys = _flatten_keys(en_data)

    for lf in sorted(trans_dir.glob("*.json")):
        if lf.name == "en.json":
            continue
        ldata, lerr = read_json(lf)
        if lerr or not isinstance(ldata, dict):
            continue
        lkeys = _flatten_keys(ldata)
        missing = sorted(en_keys - lkeys)
        extra = sorted(lkeys - en_keys)
        if missing:
            sample = ", ".join(missing[:3]) + ("..." if len(missing) > 3 else "")
            report.add(
                "HACS-ORG-002",
                "ORG",
                rel_path(repo_path, lf),
                f"Translation file `{lf.name}` is missing {len(missing)} key(s) present in `en.json` ({sample}).",
                "Sync missing translation keys with `translations/en.json`.",
                DOC_STD,
            )
        if extra:
            sample = ", ".join(extra[:3]) + ("..." if len(extra) > 3 else "")
            report.add(
                "HACS-ORG-002",
                "ORG",
                rel_path(repo_path, lf),
                f"Translation file `{lf.name}` has {len(extra)} extra key(s) absent from `en.json` ({sample}).",
                "Remove obsolete translation keys not present in `translations/en.json`.",
                DOC_STD,
            )


def _check_repo_tooling(repo_path: Path, report: RepoReport) -> None:
    """Require standardized root files and tracked `tests/`."""
    for name in REQUIRED_ROOT_FILES:
        if not (repo_path / name).is_file():
            report.add(
                "HACS-ORG-003",
                "ORG",
                name,
                f"Missing standardized repository root file `{name}`.",
                f"Add `{name}` at the repository root.",
                DOC_REPO,
            )

    gitignore = repo_path / ".gitignore"
    if gitignore.is_file():
        gi_text = read_text_safe(gitignore)
        for idx, line in enumerate(gi_text.splitlines(), start=1):
            if line.strip() in ("tests/", "tests", "/tests/", "/tests"):
                report.add(
                    "HACS-ORG-003",
                    "ORG",
                    ".gitignore",
                    "`.gitignore` excludes `tests/`, preventing automated CI test tracking.",
                    "Remove `tests/` from `.gitignore` and commit the unit test suite.",
                    DOC_REPO,
                    line=idx,
                )

    if not (repo_path / "tests").is_dir():
        report.add(
            "HACS-ORG-003",
            "ORG",
            "tests",
            "Missing `tests/` directory at repository root.",
            "Add a `tests/` directory with pytest unit tests.",
            DOC_REPO,
        )


def _check_ci_workflow(repo_path: Path, report: RepoReport) -> None:
    """Ensure `ci.yaml` runs both read-only `ruff check` and `pytest`."""
    wf_dir = repo_path / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(list(wf_dir.glob("*.yaml")) + list(wf_dir.glob("*.yml"))):
            wf_text = read_text_safe(wf)
            if "hacs-common.yaml@" in wf_text and not re.search(r"run_pytest\s*:\s*false\b", wf_text):
                return
    ci_path = next(
        (wf_dir / name for name in ("ci.yaml", "ci.yml") if (wf_dir / name).is_file()),
        None,
    )
    if ci_path is None:
        report.add(
            "HACS-ORG-004",
            "ORG",
            ".github/workflows/ci.yaml",
            "Missing standardized `ci.yaml` workflow.",
            "Add `.github/workflows/ci.yaml` running `ruff check .` and `pytest`.",
            DOC_REPO,
        )
        return
    text = read_text_safe(ci_path)
    rel_c = rel_path(repo_path, ci_path)
    if "ruff check" not in text:
        report.add(
            "HACS-ORG-004",
            "ORG",
            rel_c,
            "`ci.yaml` does not run `ruff check`.",
            "Add a `ruff check .` step to `ci.yaml`.",
            DOC_REPO,
        )
    if "pytest" not in text:
        report.add(
            "HACS-ORG-004",
            "ORG",
            rel_c,
            "`ci.yaml` does not run `pytest`.",
            "Add a `pytest` step to `ci.yaml` (replace bare `unittest` or compile-only CI).",
            DOC_REPO,
        )


def _check_github_dir_hygiene(repo_path: Path, report: RepoReport) -> None:
    """Flag stray/duplicate files directly under `.github/`."""
    gh_dir = repo_path / ".github"
    if not gh_dir.is_dir():
        return
    issue_tpl_dir = gh_dir / "ISSUE_TEMPLATE"
    scripts_dir = gh_dir / "scripts"
    for item in sorted(gh_dir.iterdir()):
        if not item.is_file():
            continue
        if item.suffix in (".yml", ".yaml") and issue_tpl_dir.is_dir() and (issue_tpl_dir / item.name).is_file():
            report.add(
                "HACS-ORG-005",
                "ORG",
                rel_path(repo_path, item),
                f"Duplicate issue template `.github/{item.name}` outside `.github/ISSUE_TEMPLATE/`.",
                f"Remove stray `.github/{item.name}` (keep only `.github/ISSUE_TEMPLATE/{item.name}`).",
                DOC_REPO,
            )
        elif item.suffix == ".py" and scripts_dir.is_dir() and (scripts_dir / item.name).is_file():
            report.add(
                "HACS-ORG-005",
                "ORG",
                rel_path(repo_path, item),
                f"Duplicate helper script `.github/{item.name}` outside `.github/scripts/`.",
                f"Remove duplicate `.github/{item.name}` (keep only `.github/scripts/{item.name}`).",
                DOC_REPO,
            )


def _check_version_sync(
    repo_path: Path,
    int_dir: Path | None,
    manifest: dict[str, Any],
    report: RepoReport,
) -> None:
    """Ensure manifest version matches const.py, CHANGELOG.md, and bundled JS CARD_VERSION."""
    m_ver = str(manifest.get("version", "")).strip()
    if not m_ver:
        return

    const_path = (int_dir / "const.py") if int_dir else None
    if const_path and const_path.is_file():
        c_text = read_text_safe(const_path)
        for match in VERSION_CONST_RE.finditer(c_text):
            if match.group(1) != m_ver:
                report.add(
                    "HACS-ORG-006",
                    "ORG",
                    rel_path(repo_path, const_path),
                    f"Version constant `{match.group(1)}` does not match `manifest.json` (`{m_ver}`).",
                    f"Update version constant to `{m_ver}`.",
                    DOC_REPO,
                    line=c_text[: match.start()].count("\n") + 1,
                )

    changelog = repo_path / "CHANGELOG.md"
    if changelog.is_file():
        cl_text = read_text_safe(changelog)
        first = CHANGELOG_VER_RE.search(cl_text)
        if first and first.group(1) != m_ver:
            report.add(
                "HACS-ORG-006",
                "ORG",
                "CHANGELOG.md",
                f"Latest `CHANGELOG.md` entry (`{first.group(1)}`) does not match `manifest.json` (`{m_ver}`).",
                f"Sync `CHANGELOG.md` top version heading with `{m_ver}`.",
                DOC_REPO,
                line=cl_text[: first.start()].count("\n") + 1,
            )

    if int_dir and (int_dir / "frontend").is_dir():
        for jf in sorted((int_dir / "frontend").glob("*.js")):
            jt = read_text_safe(jf)
            m = JS_CARD_VER_RE.search(jt)
            if m and m.group(1) != m_ver:
                report.add(
                    "HACS-ORG-006",
                    "ORG",
                    rel_path(repo_path, jf),
                    f"`CARD_VERSION` (`{m.group(1)}`) does not match `manifest.json` (`{m_ver}`).",
                    f"Sync `CARD_VERSION` to `{m_ver}`.",
                    DOC_REPO,
                    line=jt[: m.start()].count("\n") + 1,
                )


def _check_hacs_json_minimal(repo_path: Path, report: RepoReport) -> None:
    """Flag legacy/unneeded `render_readme` key in `hacs.json` for uniform minimal schema."""
    hacs_json, _ = read_json(repo_path / "hacs.json")
    if isinstance(hacs_json, dict) and "render_readme" in hacs_json:
        report.add(
            "HACS-ORG-007",
            "ORG",
            "hacs.json",
            "Legacy `render_readme` key in `hacs.json` differs from standard minimal schema.",
            "Remove `render_readme` from `hacs.json` (HACS always renders `README.md`).",
            DOC_REPO,
        )


def _check_readme_uniformity(repo_path: Path, manifest: dict[str, Any], report: RepoReport) -> None:
    """Check badge integrity, ToC anchors, fenced-code hygiene, and internal heading consistency."""
    readme = repo_path / "README.md"
    if not readme.is_file():
        return
    text = read_text_safe(readme)
    lines = text.splitlines()
    domain = str(manifest.get("domain", ""))
    git_slug = get_git_remote_slug(repo_path)

    headings, valid_slugs, in_fence = _parse_readme_headings(text)
    for idx, level_str, heading_text in headings:
        if len(level_str) == 1 and idx > 1:
            report.add(
                "HACS-ORG-009",
                "ORG",
                "README.md",
                f"Unexpected H1 heading `# {heading_text}` outside line 1 (possible unclosed code fence).",
                "Close any open code fence or downgrade section heading to `##`.",
                DOC_REPO,
                line=idx,
            )

    if in_fence:
        report.add(
            "HACS-ORG-009",
            "ORG",
            "README.md",
            "Unclosed triple-backtick code fence detected in `README.md`.",
            "Add closing ```` ``` ```` fence.",
            DOC_REPO,
        )

    # Verify relative local image references in README.md resolve to files inside the repo.
    in_img_fence = False
    repo_real = repo_path.resolve()
    for idx, line in enumerate(lines, start=1):
        if line.lstrip().startswith("```"):
            in_img_fence = not in_img_fence
            continue
        if in_img_fence:
            continue
        img_targets = [m.group(1) for m in MD_IMAGE_RE.finditer(line)] + [
            m.group(1) for m in HTML_IMAGE_RE.finditer(line)
        ]
        for raw_target in img_targets:
            if raw_target.startswith(("http://", "https://", "data:", "#", "//")):
                continue
            clean_target = raw_target.split("?", 1)[0].split("#", 1)[0].lstrip("/")
            if not clean_target:
                continue
            candidate = (repo_path / clean_target).resolve()
            if (repo_real not in candidate.parents and candidate != repo_real) or not candidate.is_file():
                report.add(
                    "HACS-ORG-009",
                    "ORG",
                    "README.md",
                    f"Broken local README image reference `{raw_target}` (file not found).",
                    f"Add `{clean_target}` or update the image link in `README.md`.",
                    DOC_REPO,
                    line=idx,
                )

    # Badge integrity checks.
    for idx, line in enumerate(lines[:30], start=1):
        if "badge/nse-" in line:
            report.add(
                "HACS-ORG-008",
                "ORG",
                "README.md",
                "Broken shields.io license badge label (`badge/nse-` typo instead of `badge/License-`).",
                "Fix badge URL to `badge/License-MIT-...`.",
                DOC_REPO,
                line=idx,
            )
        if domain:
            am = BADGE_ANALYTICS_RE.search(line)
            if am and am.group(1) != domain:
                report.add(
                    "HACS-ORG-008",
                    "ORG",
                    "README.md",
                    f"HA Analytics badge queries `$.{am.group(1)}.total` instead of domain `$.{domain}.total`.",
                    f"Change query parameter to `$.{domain}.total`.",
                    DOC_REPO,
                    line=idx,
                )
        for wm in BADGE_WF_RE.finditer(line):
            owner, rname, wf_file = wm.group(1), wm.group(2), wm.group(3)
            if git_slug and f"{owner}/{rname}".lower() == git_slug.lower():
                if not (repo_path / ".github" / "workflows" / wf_file).is_file():
                    report.add(
                        "HACS-ORG-008",
                        "ORG",
                        "README.md",
                        f"Workflow badge references missing `.github/workflows/{wf_file}`.",
                        f"Update badge URL or add `.github/workflows/{wf_file}`.",
                        DOC_REPO,
                        line=idx,
                    )

    # Verify Table of Contents anchor links resolve to real headings.
    toc_start = next((idx for idx, line in enumerate(lines) if "table of contents" in line.lower() and line.startswith("##")), None)
    if toc_start is not None:
        toc_end = next(
            (idx for idx in range(toc_start + 1, len(lines)) if lines[idx].startswith("## ")),
            len(lines),
        )
        for idx in range(toc_start + 1, toc_end):
            for lm in TOC_LINK_RE.finditer(lines[idx]):
                anchor = lm.group(1).lower()
                if anchor not in valid_slugs and anchor.strip("-") not in valid_slugs:
                    report.add(
                        "HACS-ORG-009",
                        "ORG",
                        "README.md",
                        f"Broken Table of Contents anchor `#{lm.group(1)}` (no matching heading).",
                        "Fix anchor slug or add the missing section heading.",
                        DOC_REPO,
                        line=idx + 1,
                    )

    # Internal consistency: flag mixed emoji-prefixed and plain ASCII H2 headings within one README,
    # without requiring any specific wording or forcing emojis when a repo uses plain headings throughout.
    h2_headings = [(ln, heading_text) for ln, level_str, heading_text in headings if level_str == "##"]
    emoji_h2s = [(ln, ht) for ln, ht in h2_headings if _has_leading_emoji(ht)]
    plain_h2s = [(ln, ht) for ln, ht in h2_headings if ht and not _has_leading_emoji(ht)]
    if emoji_h2s and plain_h2s:
        minority = plain_h2s if len(plain_h2s) <= len(emoji_h2s) else emoji_h2s
        majority_style = "emoji-prefixed" if len(plain_h2s) <= len(emoji_h2s) else "plain"
        for ln, ht in minority:
            report.add(
                "HACS-ORG-010",
                "ORG",
                "README.md",
                f"Inconsistent `##` heading style in `README.md`: `## {ht}` differs from the file's majority {majority_style} style.",
                f"Make all `##` headings consistently {majority_style}.",
                DOC_REPO,
                line=ln,
                severity=Severity.WARNING,
            )

    # Internal consistency: flag duplicate H2 section titles (case-insensitive, ignoring leading emoji).
    seen_h2: dict[str, int] = {}
    for ln, ht in h2_headings:
        norm = _strip_leading_emoji(ht).lower()
        if not norm:
            continue
        if norm in seen_h2:
            report.add(
                "HACS-ORG-010",
                "ORG",
                "README.md",
                f"Duplicate `##` section heading `## {ht}` (first defined on line {seen_h2[norm]}).",
                "Merge or rename the duplicate section heading.",
                DOC_REPO,
                line=ln,
                severity=Severity.WARNING,
            )
        else:
            seen_h2[norm] = ln


def _validate_sidebar_links(wdir: Path, report: RepoReport) -> None:
    """Validate relative wiki links in `_Sidebar.md`."""
    sidebar = wdir / "_Sidebar.md"
    if not sidebar.is_file():
        return
    s_text = read_text_safe(sidebar)
    for idx, line in enumerate(s_text.splitlines(), start=1):
        for lm in WIKI_LINK_RE.finditer(line):
            target = lm.group(1)
            if target.startswith(("http://", "https://")):
                continue
            if not (wdir / f"{target}.md").is_file() and not (wdir / target).is_file():
                report.add(
                    "HACS-ORG-011",
                    "ORG",
                    f"../{wdir.name}/_Sidebar.md",
                    f"Wiki `_Sidebar.md` links to missing page `{target}`.",
                    f"Create `{target}.md` or update `_Sidebar.md`.",
                    DOC_REPO,
                    line=idx,
                    severity=Severity.WARNING,
                )


def _check_wiki_uniformity(
    repo_path: Path,
    wiki_path: Path | None,
    report: RepoReport,
) -> None:
    """Validate wiki link integrity when a companion or shared parent wiki is present.

    Single-repo scans never force creation of a separate Wiki repository or
    organization-specific page names; consistency across sibling wikis is
    checked in `check_cross_repo_consistency()`.
    """
    readme = repo_path / "README.md"
    r_text = read_text_safe(readme) if readme.is_file() else ""
    wdir = wiki_path or (repo_path.parent / f"{repo_path.name}-wiki")

    if wdir.is_dir():
        if not (wdir / "Home.md").is_file():
            report.add(
                "HACS-ORG-011",
                "ORG",
                f"../{wdir.name}/Home.md",
                f"Companion Wiki `../{wdir.name}` is missing `Home.md`.",
                "Add a `Home.md` landing page to the Wiki.",
                DOC_REPO,
                severity=Severity.WARNING,
            )
        _validate_sidebar_links(wdir, report)
        own_pages = sorted({m.group(2) for m in WIKI_URL_RE.finditer(r_text) if m.group(1) == repo_path.name})
        for page in own_pages:
            if not (wdir / f"{page}.md").is_file():
                report.add(
                    "HACS-ORG-011",
                    "ORG",
                    "README.md",
                    f"README links to missing Wiki page `{page}` in `../{wdir.name}`.",
                    f"Create `../{wdir.name}/{page}.md` or fix the link in `README.md`.",
                    DOC_REPO,
                    severity=Severity.WARNING,
                )
        return

    if wiki_path is None and os.environ.get("GITHUB_ACTIONS") == "true":
        return

    shared_links = [
        (m.group(1), m.group(2))
        for m in WIKI_URL_RE.finditer(r_text)
        if m.group(1) != repo_path.name
    ]
    if shared_links:
        parent_repos = {p for p, _ in shared_links}
        for parent_repo in sorted(parent_repos):
            shared_wdir = repo_path.parent / f"{parent_repo}-wiki"
            if shared_wdir.is_dir():
                linked_pages = sorted({pg for p, pg in shared_links if p == parent_repo})
                for page in linked_pages:
                    if not (shared_wdir / f"{page}.md").is_file():
                        report.add(
                            "HACS-ORG-011",
                            "ORG",
                            "README.md",
                            f"README links to missing shared Wiki page `{page}` in `../{shared_wdir.name}`.",
                            f"Create `../{shared_wdir.name}/{page}.md` or fix the link in `README.md`.",
                            DOC_REPO,
                            severity=Severity.WARNING,
                        )
                _validate_sidebar_links(shared_wdir, report)


def _pick_majority(counter: Counter[str]) -> str:
    """Return the most common value, breaking ties deterministically."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def check_cross_repo_consistency(suite: SuiteReport) -> None:
    """Compare README and Wiki conventions across 2+ scanned repositories.

    Flags outliers relative to the majority convention observed across the
    provided repositories rather than enforcing hardcoded naming or emojis.
    """
    if len(suite.repos) < 2:
        return

    # Collect README headings, emoji style, H1 suffix, badges, sections, and support footer per repo.
    repo_styles: list[tuple[RepoReport, str]] = []
    h2_groups: dict[str, list[tuple[RepoReport, int, str]]] = {}
    h3_groups: dict[str, list[tuple[RepoReport, int, str]]] = {}
    readme_repos: list[tuple[RepoReport, str, list[str]]] = []
    integ_h1_suffixes: list[tuple[RepoReport, str]] = []
    repo_h2_group_sets: dict[str, set[str]] = {}

    for report in suite.repos:
        readme = report.repo_path / "README.md"
        if not readme.is_file():
            continue
        r_text = read_text_safe(readme)
        r_lines = r_text.splitlines()
        readme_repos.append((report, r_text, r_lines))

        headings, _, _ = _parse_readme_headings(r_text)
        h1s = [(ln, ht) for ln, lvl, ht in headings if lvl == "#" and ht]
        if report.category == Category.INTEGRATION and h1s and ": " in h1s[0][1]:
            integ_h1_suffixes.append((report, h1s[0][1].split(": ", 1)[1].strip()))

        h2s = [(ln, ht) for ln, lvl, ht in headings if lvl == "##" and ht]
        h3s = [(ln, ht) for ln, lvl, ht in headings if lvl == "###" and ht]

        if len(h2s) >= 2:
            emoji_count = sum(1 for _, ht in h2s if _has_leading_emoji(ht))
            if emoji_count == len(h2s):
                repo_styles.append((report, "emoji"))
            elif emoji_count == 0:
                repo_styles.append((report, "plain"))

        present_groups: set[str] = set()
        for ln, ht in h2s:
            norm = _strip_leading_emoji(ht).lower()
            for group, aliases in SEMANTIC_H2_GROUPS.items():
                if norm in aliases:
                    h2_groups.setdefault(group, []).append((report, ln, f"## {ht}"))
                    present_groups.add(group)
                    break
        repo_h2_group_sets[report.repo_name] = present_groups

        for ln, ht in h3s:
            norm = _strip_leading_emoji(ht).lower()
            for group, aliases in SEMANTIC_H3_GROUPS.items():
                if norm in aliases:
                    h3_groups.setdefault(group, []).append((report, ln, f"### {ht}"))
                    break

    # 1. Cross-repo H2 emoji vs plain consistency.
    if len({style for _, style in repo_styles}) > 1:
        majority_style = _pick_majority(Counter(style for _, style in repo_styles))
        for report, style in repo_styles:
            if style != majority_style:
                report.add(
                    "HACS-ORG-010",
                    "ORG",
                    "README.md",
                    f"README uses {style} `##` headings while sibling repositories mostly use {majority_style} headings.",
                    f"Align `##` heading style to {majority_style} to match sibling repositories.",
                    DOC_REPO,
                    severity=Severity.WARNING,
                )

    # 2. Cross-repo semantic H2 & H3 section naming consistency.
    for group_map in (h2_groups, h3_groups):
        for entries in group_map.values():
            distinct_repos = {r.repo_name for r, _, _ in entries}
            if len(distinct_repos) < 2:
                continue
            counts = Counter(heading for _, _, heading in entries)
            if len(counts) <= 1:
                continue
            majority_heading = _pick_majority(counts)
            for report, ln, heading in entries:
                if heading != majority_heading:
                    report.add(
                        "HACS-ORG-010",
                        "ORG",
                        "README.md",
                        f"Inconsistent section heading `{heading}` across scanned repositories (majority uses `{majority_heading}`).",
                        f"Rename `{heading}` to `{majority_heading}` for cross-repository consistency.",
                        DOC_REPO,
                        line=ln,
                        severity=Severity.WARNING,
                    )

    # 2b. Cross-repo H1 title suffix consistency across integration repos.
    integ_readme_repos = [(r, txt, lns) for r, txt, lns in readme_repos if r.category == Category.INTEGRATION]
    if len(integ_h1_suffixes) >= 2:
        suf_counts = Counter(suf for _, suf in integ_h1_suffixes)
        maj_suffix, maj_count = sorted(suf_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        if maj_count >= 2 and maj_count >= (len(integ_readme_repos) / 2):
            for report, _txt, lns in integ_readme_repos:
                first_h1 = next((line[2:].strip() for line in lns if line.startswith("# ")), "")
                if not first_h1.endswith(f": {maj_suffix}"):
                    report.add(
                        "HACS-ORG-010",
                        "ORG",
                        "README.md",
                        f"H1 title `{first_h1}` lacks the `: {maj_suffix}` suffix used by sibling repositories.",
                        f"Update the H1 title to end with `: {maj_suffix}` for brand consistency.",
                        DOC_REPO,
                        line=1,
                        severity=Severity.WARNING,
                    )

    # 2c. Cross-repo top badge header consistency (top 25 lines).
    for badge_name, pattern, integ_only in BADGE_CATEGORY_PATTERNS:
        eligible = integ_readme_repos if integ_only else readme_repos
        if len(eligible) < 2:
            continue
        has_badge = [(r, bool(pattern.search("\n".join(lns[:25])))) for r, _txt, lns in eligible]
        present_count = sum(1 for _, ok in has_badge if ok)
        if present_count >= 2 and present_count >= (len(eligible) / 2) and present_count < len(eligible):
            for report, ok in has_badge:
                if not ok:
                    report.add(
                        "HACS-ORG-010",
                        "ORG",
                        "README.md",
                        f"README top badge header is missing the `{badge_name}` badge used by sibling repositories.",
                        f"Add the `{badge_name}` badge to the top of `README.md` to match sibling repositories.",
                        DOC_REPO,
                        line=1,
                        severity=Severity.WARNING,
                    )

    # 2d. Cross-repo core section presence consistency across integration repos.
    if len(integ_readme_repos) >= 2:
        for group in CORE_H2_GROUPS:
            entries = h2_groups.get(group, [])
            integ_entries = [e for e in entries if e[0].category == Category.INTEGRATION]
            present_repos = {e[0].repo_name for e in integ_entries}
            if len(present_repos) >= 2 and len(present_repos) >= (len(integ_readme_repos) / 2) and len(present_repos) < len(integ_readme_repos):
                maj_heading = _pick_majority(Counter(h for _, _, h in integ_entries))
                for report, _txt, _lns in integ_readme_repos:
                    if group not in repo_h2_group_sets.get(report.repo_name, set()):
                        report.add(
                            "HACS-ORG-010",
                            "ORG",
                            "README.md",
                            f"README is missing core section `{maj_heading}` present in sibling repositories.",
                            f"Add `{maj_heading}` to `README.md` for consistent documentation structure.",
                            DOC_REPO,
                            severity=Severity.WARNING,
                        )

    # 2e. Cross-repo support / sponsor footer consistency (bottom 25 lines).
    if len(readme_repos) >= 2:
        has_footer = [(r, bool(SUPPORT_FOOTER_RE.search("\n".join(lns[-25:])))) for r, _txt, lns in readme_repos]
        footer_count = sum(1 for _, ok in has_footer if ok)
        if footer_count >= 2 and footer_count >= (len(readme_repos) / 2) and footer_count < len(readme_repos):
            for report, ok in has_footer:
                if not ok:
                    report.add(
                        "HACS-ORG-010",
                        "ORG",
                        "README.md",
                        "README is missing the support/sponsor footer used by sibling repositories.",
                        "Add the consistent support/sponsor badge footer at the bottom of `README.md`.",
                        DOC_REPO,
                        severity=Severity.WARNING,
                    )

    # 3. Cross-repo Wiki presence & navigation file consistency (local scans only).
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return

    integ_repos = [r for r in suite.repos if r.category == Category.INTEGRATION]
    if len(integ_repos) < 2:
        return

    has_wiki_map: dict[str, bool] = {}
    dedicated_wikis: list[tuple[RepoReport, Path]] = []
    for report in integ_repos:
        wdir = report.repo_path.parent / f"{report.repo_path.name}-wiki"
        if wdir.is_dir():
            has_wiki_map[report.repo_name] = True
            dedicated_wikis.append((report, wdir))
            continue
        readme = report.repo_path / "README.md"
        r_text = read_text_safe(readme) if readme.is_file() else ""
        has_shared = any(
            m.group(1) != report.repo_name and (report.repo_path.parent / f"{m.group(1)}-wiki").is_dir()
            for m in WIKI_URL_RE.finditer(r_text)
        )
        has_wiki_map[report.repo_name] = has_shared

    if any(has_wiki_map.values()) and not all(has_wiki_map.values()):
        with_wiki = sum(1 for v in has_wiki_map.values() if v)
        if with_wiki >= (len(integ_repos) / 2):
            for report in integ_repos:
                if not has_wiki_map[report.repo_name]:
                    report.add(
                        "HACS-ORG-011",
                        "ORG",
                        f"../{report.repo_path.name}-wiki",
                        "Missing companion Wiki (or shared parent Wiki links) while sibling repositories maintain Wikis.",
                        "Add a companion Wiki repository or link to a shared parent integration Wiki in `README.md`.",
                        DOC_REPO,
                        severity=Severity.WARNING,
                    )

    if len(dedicated_wikis) >= 2:
        for nav_file in ("_Sidebar.md", "_Footer.md"):
            present = sum(1 for _, wd in dedicated_wikis if (wd / nav_file).is_file())
            if 0 < present < len(dedicated_wikis) and present >= (len(dedicated_wikis) / 2):
                for report, wd in dedicated_wikis:
                    if not (wd / nav_file).is_file():
                        report.add(
                            "HACS-ORG-011",
                            "ORG",
                            f"../{wd.name}/{nav_file}",
                            f"Wiki `../{wd.name}` is missing `{nav_file}` while sibling Wikis include it.",
                            f"Add `{nav_file}` to `../{wd.name}` for cross-repository Wiki consistency.",
                            DOC_REPO,
                            severity=Severity.WARNING,
                        )
