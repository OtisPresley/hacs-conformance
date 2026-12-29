"""Strict cross-repository uniformity checks (`--profile strict`)."""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path
from typing import Any

from ..models import Category, RepoReport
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

CANONICAL_README_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Table of Contents", re.compile(r"^##\s+📖\s+Table of Contents\s*$")),
    ("Core Highlights", re.compile(r"^##\s+✨\s+Core Highlights\s*$")),
    ("Installation", re.compile(r"^##\s+📦\s+Installation\s*$")),
    ("Documentation", re.compile(r"^##\s+📘\s+Documentation\s*$")),
    ("Troubleshooting & Support", re.compile(r"^##\s+🔧\s+Troubleshooting\s+&\s+Support\s*$")),
    ("Community & Project Links", re.compile(r"^##\s+💬\s+Community\s+&\s+Project Links\s*$")),
)

CANONICAL_WIKI_PAGES = (
    "Home.md",
    "Installation.md",
    "Integration-Configuration.md",
    "Troubleshooting.md",
    "FAQ.md",
    "_Sidebar.md",
    "_Footer.md",
)

VERSION_CONST_RE = re.compile(r"""^(?:INTEGRATION_VERSION|CARD_VERSION)\s*=\s*["']([^"']+)["']""", re.MULTILINE)
CHANGELOG_VER_RE = re.compile(r"""^##\s+\[?v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)\]?""", re.MULTILINE)
SHARED_WIKI_LINK_RE = re.compile(r"https://github\.com/[^/\s]+/([^/\s]+)/wiki/([^/\s)#?]+)")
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
        # Drop punctuation / emoji symbols.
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
    """Run strict cross-repository uniformity checks."""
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
        _check_wiki_uniformity(repo_path, int_dir, wiki_path, report)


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
            "Redundant `strings.json` found; standardize all HACS integrations on `translations/` only.",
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
                f"Add `{name}` matching the organization template.",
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
    """Check badge integrity, ToC anchors, fenced-code hygiene, and canonical headings."""
    readme = repo_path / "README.md"
    if not readme.is_file():
        return
    text = read_text_safe(readme)
    lines = text.splitlines()
    domain = str(manifest.get("domain", ""))
    git_slug = get_git_remote_slug(repo_path)

    # Track fenced code blocks so `# comment` inside bash/yaml fences isn't mistaken for headings.
    in_fence = False
    headings: list[tuple[int, str]] = []
    valid_slugs: set[str] = set()
    for idx, line in enumerate(lines, start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if re.match(r"^#{1,6}\s+", line):
            level_str, rest = line.split(" ", 1)
            heading_text = rest.strip()
            headings.append((idx, line.strip()))
            valid_slugs.update(_github_heading_slugs(heading_text))
            if len(level_str) == 1 and idx > 1:
                report.add(
                    "HACS-ORG-009",
                    "ORG",
                    "README.md",
                    f"Unexpected H1 heading `{line.strip()}` outside line 1 (possible unclosed code fence).",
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

    # Canonical section heading check.
    h2_headings = [(ln, line) for ln, line in headings if line.startswith("## ")]
    h2_lines = [line for _, line in h2_headings]
    h3_lines = {line for _, line in headings if line.startswith("### ")}
    for label, pattern in CANONICAL_README_PATTERNS:
        if not any(pattern.match(h) for h in h2_lines):
            report.add(
                "HACS-ORG-010",
                "ORG",
                "README.md",
                f"README is missing canonical section heading matching `{label}` (`{pattern.pattern}`).",
                f"Rename or add the canonical emoji-prefixed `{label}` heading.",
                DOC_REPO,
            )

    for ln, h2 in h2_headings:
        h2_text = h2[3:].strip()
        if h2_text and ord(h2_text[0]) < 128:
            report.add(
                "HACS-ORG-010",
                "ORG",
                "README.md",
                f"Section heading `{h2}` is missing a leading emoji prefix.",
                f"Prefix `{h2}` with a matching emoji (e.g., `## 🏷️ {h2_text}`).",
                DOC_REPO,
                line=ln,
            )

    if any(h == "## 📦 Installation" for h in h2_lines):
        for req_h3 in ("### HACS (Recommended)", "### Manual Install"):
            if req_h3 not in h3_lines:
                report.add(
                    "HACS-ORG-010",
                    "ORG",
                    "README.md",
                    f"Installation section is missing canonical subheading `{req_h3}`.",
                    f"Add or rename the subheading to exactly `{req_h3}`.",
                    DOC_REPO,
                )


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
                )


def _check_wiki_uniformity(
    repo_path: Path,
    int_dir: Path | None,
    wiki_path: Path | None,
    report: RepoReport,
) -> None:
    """Validate companion `<repo>-wiki` (or shared parent wiki) pages and sidebar links."""
    wdir = wiki_path or (repo_path.parent / f"{repo_path.name}-wiki")
    if not wdir.is_dir():
        if wiki_path is None:
            readme = repo_path / "README.md"
            if readme.is_file():
                r_text = read_text_safe(readme)
                shared_links = [
                    (m.group(1), m.group(2))
                    for m in SHARED_WIKI_LINK_RE.finditer(r_text)
                    if m.group(1) != repo_path.name
                ]
                if shared_links:
                    if os.environ.get("GITHUB_ACTIONS") == "true":
                        return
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
                                    )
                            _validate_sidebar_links(shared_wdir, report)
                            return
        if wiki_path is None and os.environ.get("GITHUB_ACTIONS") == "true":
            return
        report.add(
            "HACS-ORG-011",
            "ORG",
            f"../{repo_path.name}-wiki",
            f"No companion Wiki repository found at `../{repo_path.name}-wiki`.",
            "Initialize and maintain a dedicated Wiki repository (or link to a shared parent integration Wiki in `README.md`).",
            DOC_REPO,
        )
        return

    required = list(CANONICAL_WIKI_PAGES)
    if int_dir and (int_dir / "frontend").is_dir():
        required.append("Lovelace-Card.md")

    for page in required:
        if not (wdir / page).is_file():
            report.add(
                "HACS-ORG-011",
                "ORG",
                f"../{wdir.name}/{page}",
                f"Companion Wiki is missing canonical page `{page}`.",
                f"Add `{page}` following the standard Wiki template.",
                DOC_REPO,
            )

    _validate_sidebar_links(wdir, report)
