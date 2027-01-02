"""Unit tests for frontend JS checks, strict consistency checks, and upstream drift helper."""

from __future__ import annotations

import json
from pathlib import Path

from hacs_conformance import cli
from hacs_conformance.checks.org_strict import check_cross_repo_consistency
from hacs_conformance.cli import scan_repository
from hacs_conformance.models import Category, Profile, Severity, SuiteReport
from hacs_conformance.upstream_sync import check_upstream_drift


def _make_min_repo(path: Path, domain: str, readme: str) -> Path:
    int_dir = path / "custom_components" / domain
    int_dir.mkdir(parents=True)
    (int_dir / "manifest.json").write_text(json.dumps({"domain": domain, "version": "1.0.0"}), encoding="utf-8")
    (path / "README.md").write_text(readme, encoding="utf-8")
    return path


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


def test_frontend_full_entity_registry_list_and_extended_entities(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad" / "custom_components" / "ui_bad" / "frontend"
    bad_dir.mkdir(parents=True)
    (bad_dir / "card.js").write_text(
        """
class BadCard {
  async load(hass) {
    const all = await hass.callWS({ type: "config/entity_registry/list" });
    const event = new CustomEvent("context-request");
    event.context = "extendedEntities";
    return [all, extendedEntitiesContext];
  }
}
""",
        encoding="utf-8",
    )
    bad_report = scan_repository(tmp_path / "bad", category=Category.INTEGRATION, profile=Profile.HACS)
    fe029_bad = [f for f in bad_report.findings if f.rule_id == "HACS-FE-029"]
    assert len(fe029_bad) == 3
    assert all(f.severity == Severity.WARNING for f in fe029_bad)

    good_dir = tmp_path / "good" / "custom_components" / "ui_good" / "frontend"
    good_dir.mkdir(parents=True)
    (good_dir / "card.js").write_text(
        """
// Avoid config/entity_registry/list and extendedEntities in custom cards.
class GoodCard {
  async load(hass, deviceId) {
    const entityIds = Object.values(hass.entities)
      .filter((entity) => entity.device_id === deviceId)
      .map((entity) => entity.entity_id);
    const display = await hass.callWS({ type: "config/entity_registry/list_for_display" });
    const extendedEntities = await hass.callWS({
      type: "config/entity_registry/get_entries",
      entity_ids: entityIds,
    });
    const event = new CustomEvent("context-request");
    event.context = "entities";
    return [display, extendedEntities];
  }
}
""",
        encoding="utf-8",
    )
    good_report = scan_repository(tmp_path / "good", category=Category.INTEGRATION, profile=Profile.HACS)
    assert not [f for f in good_report.findings if f.rule_id == "HACS-FE-029"]


def test_strict_org_checks_detect_strings_badges_toc_and_mixed_style(tmp_path: Path, monkeypatch) -> None:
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
        "- [Missing](#does-not-exist)\n"
        "## Plain Heading\n",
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
    ):
        assert expected in ids, f"Missing {expected}; got {sorted(ids)}"
    # Single repo without a wiki should NOT be forced to create one.
    assert "HACS-ORG-011" not in ids


def test_single_repo_custom_plain_headings_and_no_wiki_passes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    repo = _make_min_repo(
        tmp_path / "solo-int",
        "solo_int",
        "# Solo Int\n\n"
        "## Features\n\n"
        "## Getting Started\n\n"
        "### HACS\n\n"
        "### Manual\n\n"
        "## Docs\n\n"
        "## Support\n",
    )
    rep = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert not [f for f in rep.findings if f.rule_id in ("HACS-ORG-010", "HACS-ORG-011")]


def test_wiki_link_integrity_dedicated_and_shared(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    # Dedicated wiki only checks Home.md, _Sidebar.md links, and README same-repo wiki links.
    repo = _make_min_repo(
        tmp_path / "demo-int",
        "demo_int",
        "# Demo\nSee [Guide](https://github.com/owner/demo-int/wiki/My-Custom-Page).\n",
    )
    wiki = tmp_path / "demo-int-wiki"
    wiki.mkdir()
    (wiki / "Home.md").write_text("# Home\n", encoding="utf-8")
    (wiki / "My-Custom-Page.md").write_text("# Guide\n", encoding="utf-8")
    (wiki / "_Sidebar.md").write_text("- [Guide](My-Custom-Page)\n", encoding="utf-8")

    rep_ok = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert not [f for f in rep_ok.findings if f.rule_id == "HACS-ORG-011"]

    # Missing linked page in README or _Sidebar.md triggers HACS-ORG-011.
    (wiki / "_Sidebar.md").write_text("- [Broken](Missing-Page)\n", encoding="utf-8")
    rep_bad_sb = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert "HACS-ORG-011" in {f.rule_id for f in rep_bad_sb.findings}

    # Shared parent wiki link validation.
    parent_wiki = tmp_path / "parent-int-wiki"
    parent_wiki.mkdir()
    (parent_wiki / "Companion-Home.md").write_text("# Companion\n", encoding="utf-8")
    child = _make_min_repo(
        tmp_path / "child-int",
        "child_int",
        "See [Overview](https://github.com/owner/parent-int/wiki/Companion-Home).\n",
    )
    rep_shared_ok = scan_repository(child, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert "HACS-ORG-011" not in {f.rule_id for f in rep_shared_ok.findings}

    (child / "README.md").write_text(
        "See [Missing](https://github.com/owner/parent-int/wiki/No-Such-Page).\n",
        encoding="utf-8",
    )
    rep_shared_bad = scan_repository(child, category=Category.INTEGRATION, profile=Profile.STRICT)
    org11 = [f for f in rep_shared_bad.findings if f.rule_id == "HACS-ORG-011"]
    assert len(org11) == 1
    assert org11[0].file == "README.md"


def test_cross_repo_consistency_flags_outliers_and_allows_shared_style(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    r1 = _make_min_repo(
        tmp_path / "repo-a",
        "repo_a",
        "# A\n\n## Features\n\n## Installation\n\n### HACS\n\n### Manual Install\n\n## Documentation\n",
    )
    r2 = _make_min_repo(
        tmp_path / "repo-b",
        "repo_b",
        "# B\n\n## Features\n\n## Installation\n\n### HACS\n\n### Manual Install\n\n## Documentation\n",
    )
    r3 = _make_min_repo(
        tmp_path / "repo-c",
        "repo_c",
        "# C\n\n## ✨ Features\n\n## 📦 Installation\n\n### HACS\n\n### Manual Installation\n\n## 📘 Documentation & Wiki\n",
    )
    for wname in ("repo-a-wiki", "repo-b-wiki"):
        wd = tmp_path / wname
        wd.mkdir()
        (wd / "Home.md").write_text("# Home\n", encoding="utf-8")
        (wd / "_Sidebar.md").write_text("- [Home](Home)\n", encoding="utf-8")

    # repos A and B match completely (plain headings, Manual Install, Documentation, wiki + _Sidebar.md).
    suite_clean = SuiteReport(
        profile=Profile.STRICT,
        repos=[
            scan_repository(r1, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r2, category=Category.INTEGRATION, profile=Profile.STRICT),
        ],
    )
    check_cross_repo_consistency(suite_clean)
    for rep in suite_clean.repos:
        assert not [f for f in rep.findings if f.rule_id in ("HACS-ORG-010", "HACS-ORG-011")]

    # Adding outlier repo C flags its divergent emoji style, section names, and missing wiki.
    suite_drift = SuiteReport(
        profile=Profile.STRICT,
        repos=[
            scan_repository(r1, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r2, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r3, category=Category.INTEGRATION, profile=Profile.STRICT),
        ],
    )
    check_cross_repo_consistency(suite_drift)
    c_rep = suite_drift.repos[2]
    c_org10 = [f.message for f in c_rep.findings if f.rule_id == "HACS-ORG-010"]
    c_org11 = [f.message for f in c_rep.findings if f.rule_id == "HACS-ORG-011"]
    assert any("emoji" in m for m in c_org10)
    assert any("Manual Install" in m for m in c_org10)
    assert any("Documentation" in m for m in c_org10)
    assert any("Missing companion Wiki" in m for m in c_org11)
    assert all(f.severity == Severity.WARNING for f in c_rep.findings if f.rule_id in ("HACS-ORG-010", "HACS-ORG-011"))


def test_cli_warnings_do_not_fail_unless_flag_set(tmp_path: Path) -> None:
    import struct
    import zlib

    def _png(w: int, h: int) -> bytes:
        def chunk(ctype: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        raw = b"\x00" + (b"\x00\x00\x00" * w)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw * h)) + chunk(b"IEND", b"")

    repo = _make_min_repo(
        tmp_path / "warn-only",
        "warn_only",
        "# Warn Only\n\n## 📖 Table of Contents\n\n## Plain Heading\n",
    )
    (repo / "ruff.toml").write_text("", encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("## [1.0.0]\n", encoding="utf-8")
    (repo / "LICENSE").write_text(
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy "
        "of this software and associated documentation files (the 'Software'), to deal in the Software "
        "without restriction, including without limitation the rights to use, copy, modify, merge, "
        "publish, distribute, sublicense, and/or sell copies of the Software.\n",
        encoding="utf-8",
    )
    (repo / "hacs.json").write_text(json.dumps({"name": "Warn Only", "homeassistant": "2024.6.0"}), encoding="utf-8")
    (repo / "tests").mkdir()
    brand_dir = repo / "custom_components" / "warn_only" / "brand"
    brand_dir.mkdir(parents=True)
    (brand_dir / "icon.png").write_bytes(_png(256, 256))
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yaml").write_text(
        "name: CI\non: [push]\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v7\n"
        "      - uses: hacs/action@main\n"
        "        with:\n          category: integration\n"
        "      - uses: home-assistant/actions/hassfest@master\n"
        "      - run: ruff check . && pytest\n",
        encoding="utf-8",
    )
    int_dir = repo / "custom_components" / "warn_only"
    (int_dir / "manifest.json").write_text(
        json.dumps(
            {
                "domain": "warn_only",
                "name": "Warn Only",
                "version": "1.0.0",
                "codeowners": ["@a"],
                "documentation": "https://github.com/a/warn-only",
                "issue_tracker": "https://github.com/a/warn-only/issues",
                "iot_class": "local_polling",
                "integration_type": "device",
                "categories": ["sensors"],
            }
        ),
        encoding="utf-8",
    )
    (int_dir / "__init__.py").write_text(
        "async def async_setup(hass, config):\n    return True\n"
        "async def async_setup_entry(hass, entry):\n    return True\n"
        "async def async_unload_entry(hass, entry):\n    return True\n",
        encoding="utf-8",
    )
    assert cli.main([str(repo), "--profile", "strict", "--format", "github"]) == 0
    assert cli.main([str(repo), "--profile", "strict", "--fail-on-warnings"]) == 1


def test_readme_local_image_validation(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    repo = _make_min_repo(
        tmp_path / "img-demo",
        "img_demo",
        "# Img Demo\n\n"
        "![Good](docs/ok.png)\n"
        '<img width="500" src="docs/ok.png?v=1" />\n'
        "![Remote](https://example.com/pic.png)\n"
        "![Missing](docs/missing.png)\n"
        '<img src="docs/missing-html.png" />\n'
        "```md\n"
        "![Ignored](docs/in-fence.png)\n"
        "```\n",
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "ok.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    rep = scan_repository(repo, category=Category.INTEGRATION, profile=Profile.STRICT)
    org09 = [f.message for f in rep.findings if f.rule_id == "HACS-ORG-009"]
    assert len(org09) == 2
    assert any("docs/missing.png" in m for m in org09)
    assert any("docs/missing-html.png" in m for m in org09)


def test_cross_repo_branding_h1_badges_sections_and_footer(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    aligned = (
        "# {title}: Home Assistant Custom Integration\n\n"
        "[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-41BDF5)](https://www.home-assistant.io/)\n"
        "[![HACS Badge](https://img.shields.io/badge/HACS-Default-41BDF5.svg)](https://hacs.xyz)\n"
        "[![HA installs](https://img.shields.io/badge/dynamic/json?url=https://analytics.home-assistant.io/custom_integrations.json&query=$.{dom}.total)](x)\n"
        "[![License: MIT](https://img.shields.io/badge/License-MIT-e0b416.svg)](LICENSE)\n"
        "[![CI](https://img.shields.io/github/actions/workflow/status/o/{repo}/ci.yaml?branch=main)](x)\n\n"
        "## 📖 Table of Contents\n\n"
        "## ✨ Core Highlights\n\n"
        "## 🛠️ Requirements\n\n"
        "## 📦 Installation\n\n"
        "## 📘 Documentation\n\n"
        "## 🔧 Troubleshooting & Support\n\n"
        "## 💬 Community & Project Links\n\n"
        "[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa)](https://github.com/sponsors/o)\n"
    )
    r1 = _make_min_repo(tmp_path / "brand-a", "brand_a", aligned.format(title="A", dom="brand_a", repo="brand-a"))
    r2 = _make_min_repo(tmp_path / "brand-b", "brand_b", aligned.format(title="B", dom="brand_b", repo="brand-b"))
    r3 = _make_min_repo(
        tmp_path / "brand-c",
        "brand_c",
        "# C\n\n## ✨ Core Highlights\n\n## 📦 Installation\n",
    )

    # Single repo scan should NOT trigger cross-repo branding warnings.
    solo = scan_repository(r3, category=Category.INTEGRATION, profile=Profile.STRICT)
    assert not [f for f in solo.findings if f.rule_id == "HACS-ORG-010"]

    # Aligned majority passes with zero ORG-010 warnings.
    clean_suite = SuiteReport(
        profile=Profile.STRICT,
        repos=[
            scan_repository(r1, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r2, category=Category.INTEGRATION, profile=Profile.STRICT),
        ],
    )
    check_cross_repo_consistency(clean_suite)
    for rep in clean_suite.repos:
        assert not [f for f in rep.findings if f.rule_id == "HACS-ORG-010"]

    # Outlier repo triggers H1 suffix, top badges, missing core sections, and support footer.
    drift_suite = SuiteReport(
        profile=Profile.STRICT,
        repos=[
            scan_repository(r1, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r2, category=Category.INTEGRATION, profile=Profile.STRICT),
            scan_repository(r3, category=Category.INTEGRATION, profile=Profile.STRICT),
        ],
    )
    check_cross_repo_consistency(drift_suite)
    msgs = [f.message for f in drift_suite.repos[2].findings if f.rule_id == "HACS-ORG-010"]
    assert any("Home Assistant Custom Integration" in m for m in msgs)
    assert any("`home_assistant` badge" in m for m in msgs)
    assert any("`hacs` badge" in m for m in msgs)
    assert any("`analytics` badge" in m for m in msgs)
    assert any("`license` badge" in m for m in msgs)
    assert any("`ci` badge" in m for m in msgs)
    assert any("missing core section `## 📖 Table of Contents`" in m for m in msgs)
    assert any("missing core section `## 🛠️ Requirements`" in m for m in msgs)
    assert any("support/sponsor footer" in m for m in msgs)
    assert all(f.severity == Severity.WARNING for f in drift_suite.repos[2].findings if f.rule_id == "HACS-ORG-010")


def test_upstream_drift_missing_lockfile(tmp_path: Path) -> None:
    has_drift, diffs = check_upstream_drift(tmp_path / "missing.json")
    assert has_drift is True
    assert diffs
