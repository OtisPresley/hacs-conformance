"""Unit tests for frontend JS checks, strict org checks, and upstream drift helper."""

from __future__ import annotations

import json
from pathlib import Path

from hacs_conformance.cli import scan_repository
from hacs_conformance.models import Category, Profile
from hacs_conformance.upstream_sync import check_upstream_drift


def test_frontend_xss_and_safe_expressions(tmp_path: Path) -> None:
    int_dir = tmp_path / "custom_components" / "ui_demo" / "frontend"
    int_dir.mkdir(parents=True)
    (int_dir / "card.js").write_text(
        """
class DemoCard {
  render(node, entity) {
    const safeName = this._escapeHtml(node.name);
    this.innerHTML = `<div id="${safeName}" onclick="doThing('${node.name}')">${entity.attributes.friendly_name}</div>`;
    return `<ha-textfield></ha-textfield><ha-markdown allow-svg></ha-markdown>`;
  }
}
""",
        encoding="utf-8",
    )
    report = scan_repository(tmp_path, category=Category.INTEGRATION, profile=Profile.HACS)
    ids = {f.rule_id for f in report.findings}
    assert "HACS-FE-001" in ids
    assert "HACS-FE-003" in ids
    assert "HACS-FE-005" in ids
    assert "HACS-FE-020" in ids


def test_frontend_escaped_helpers_with_fallbacks_not_flagged(tmp_path: Path) -> None:
    int_dir = tmp_path / "custom_components" / "ui_safe" / "frontend"
    int_dir.mkdir(parents=True)
    (int_dir / "card.js").write_text(
        """
class SafeCard {
  render(c) {
    this.innerHTML = `<input value="${this._escape(((this._draftTitle ?? c.title) || ''))}">`
      + `<input value="${escapeHtmlText(c.title || 'Default')}">`;
  }
}
""",
        encoding="utf-8",
    )
    report = scan_repository(tmp_path, category=Category.INTEGRATION, profile=Profile.HACS)
    assert not [f for f in report.findings if f.rule_id == "HACS-FE-005"]


def test_strict_org_checks_detect_strings_badges_and_toc(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    int_dir = tmp_path / "custom_components" / "org_demo"
    (int_dir / "translations").mkdir(parents=True)
    (int_dir / "strings.json").write_text("{}", encoding="utf-8")
    (int_dir / "translations" / "en.json").write_text(json.dumps({"a": {"b": "1", "c": "2"}}), encoding="utf-8")
    (int_dir / "translations" / "de.json").write_text(json.dumps({"a": {"b": "1"}}), encoding="utf-8")
    (int_dir / "manifest.json").write_text(json.dumps({"domain": "org_demo", "version": "1.2.3"}), encoding="utf-8")
    (tmp_path / "hacs.json").write_text(json.dumps({"name": "Org Demo", "render_readme": True}), encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "# Org Demo\n"
        "[![License: MIT](https://img.shields.io/badge/nse-MIT-e0b416.svg)](LICENSE)\n"
        "[![HA installs](https://img.shields.io/badge/dynamic/json?query=$.org-demo.total)](x)\n"
        "## 📖 Table of Contents\n"
        "- [Missing](#does-not-exist)\n",
        encoding="utf-8",
    )
    (tmp_path / ".gitignore").write_text("tests/\n", encoding="utf-8")
    report = scan_repository(tmp_path, category=Category.INTEGRATION, profile=Profile.STRICT)
    ids = {f.rule_id for f in report.findings}
    for expected in (
        "HACS-ORG-001",
        "HACS-ORG-002",
        "HACS-ORG-003",
        "HACS-ORG-004",
        "HACS-ORG-007",
        "HACS-ORG-008",
        "HACS-ORG-009",
        "HACS-ORG-010",
        "HACS-ORG-011",
    ):
        assert expected in ids, f"Missing {expected}; got {sorted(ids)}"


def test_upstream_drift_missing_lockfile(tmp_path: Path) -> None:
    has_drift, diffs = check_upstream_drift(tmp_path / "missing.json")
    assert has_drift is True
    assert diffs


def test_wiki_uniformity_local_vs_ci_and_explicit_wiki_path(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "demo-int"
    int_dir = repo / "custom_components" / "demo_int"
    int_dir.mkdir(parents=True)
    (int_dir / "manifest.json").write_text(json.dumps({"domain": "demo_int", "version": "1.0.0"}), encoding="utf-8")

    # Local run fails when ../demo-int-wiki is missing.
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    rep_local = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert "HACS-ORG-011" in {f.rule_id for f in rep_local.findings}

    # CI run skips missing sibling wiki when wiki_path is not provided.
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    rep_ci = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert "HACS-ORG-011" not in {f.rule_id for f in rep_ci.findings}

    # Passing an explicit wiki_path enforces canonical wiki pages even in CI.
    wiki = tmp_path / "custom-wiki"
    wiki.mkdir()
    (wiki / "Home.md").write_text("# Home\n", encoding="utf-8")
    rep_explicit = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT, wiki_path=wiki)
    assert "HACS-ORG-011" in {f.rule_id for f in rep_explicit.findings}


def test_shared_parent_wiki_links(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    parent_wiki = tmp_path / "parent-int-wiki"
    parent_wiki.mkdir()
    (parent_wiki / "Companion-Home.md").write_text("# Companion\n", encoding="utf-8")
    (parent_wiki / "_Sidebar.md").write_text("- [Home](Companion-Home)\n", encoding="utf-8")

    child = tmp_path / "child-int"
    int_dir = child / "custom_components" / "child_int"
    int_dir.mkdir(parents=True)
    (int_dir / "manifest.json").write_text(json.dumps({"domain": "child_int", "version": "1.0.0"}), encoding="utf-8")
    (child / "README.md").write_text(
        "See [Overview](https://github.com/OtisPresley/parent-int/wiki/Companion-Home).\n",
        encoding="utf-8",
    )
    rep_ok = scan_repository(child, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert "HACS-ORG-011" not in {f.rule_id for f in rep_ok.findings}

    # Missing linked page triggers HACS-ORG-011 on README.md.
    (child / "README.md").write_text(
        "See [Missing](https://github.com/OtisPresley/parent-int/wiki/No-Such-Page).\n",
        encoding="utf-8",
    )
    rep_bad = scan_repository(child, category=Category.INTEGRATION, profile=Profile.STRICT)
    org11 = [f for f in rep_bad.findings if f.rule_id == "HACS-ORG-011"]
    assert len(org11) == 1
    assert org11[0].file == "README.md"


def test_strict_canonical_readme_headings_and_install_subheadings(tmp_path: Path) -> None:
    repo = tmp_path / "readme-int"
    int_dir = repo / "custom_components" / "readme_int"
    int_dir.mkdir(parents=True)
    (int_dir / "manifest.json").write_text(json.dumps({"domain": "readme_int", "version": "1.0.0"}), encoding="utf-8")

    (repo / "README.md").write_text(
        "# Readme Int\n\n"
        "## 📖 Table of Contents\n\n"
        "## ✨ Core Highlights\n\n"
        "## 📦 Installation\n\n"
        "### HACS (Recommended)\n\n"
        "### Manual Installation\n\n"
        "## 📘 Documentation & Wiki\n\n"
        "## Services\n\n"
        "## 🔧 Troubleshooting & Support\n\n"
        "## 💬 Community & Project Links\n",
        encoding="utf-8",
    )
    rep_bad = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    org10 = [f.message for f in rep_bad.findings if f.rule_id == "HACS-ORG-010"]
    assert any("Documentation" in m for m in org10)
    assert any("Manual Install" in m for m in org10)
    assert any("leading emoji prefix" in m and "## Services" in m for m in org10)

    (repo / "README.md").write_text(
        "# Readme Int\n\n"
        "## 📖 Table of Contents\n\n"
        "## ✨ Core Highlights\n\n"
        "## 📦 Installation\n\n"
        "### HACS (Recommended)\n\n"
        "### Manual Install\n\n"
        "## 📘 Documentation\n\n"
        "## 🏷️ Services\n\n"
        "## 🔧 Troubleshooting & Support\n\n"
        "## 💬 Community & Project Links\n",
        encoding="utf-8",
    )
    rep_ok = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert not [f for f in rep_ok.findings if f.rule_id == "HACS-ORG-010"]
