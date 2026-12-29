"""Unit tests for hacs-conformance meta, brand, translations, and workflow checks."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

from hacs_conformance.cli import scan_repository
from hacs_conformance.models import Category, Profile, Severity, SuiteReport, format_github


def _make_png(width: int, height: int, marker: bytes = b"") -> bytes:
    """Build a minimal valid PNG of exact dimensions."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"\x00" + (b"\x00\x00\x00" * width)
    idat = zlib.compress(raw * height + marker)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _write_min_integration(root: Path, domain: str = "acme_demo", *, categories: list[str] | None = None) -> Path:
    int_dir = root / "custom_components" / domain
    int_dir.mkdir(parents=True)
    (root / "hacs.json").write_text(json.dumps({"name": "Acme Demo", "homeassistant": "2026.1.0"}), encoding="utf-8")
    (root / "LICENSE").write_text(
        "MIT License\n\nCopyright (c) 2026 Test\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...",
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "# Acme Demo\n\n## 📦 Installation\n\nOpen HACS and search for **Acme Demo**.\n",
        encoding="utf-8",
    )
    manifest = {
        "domain": domain,
        "name": "Acme Demo",
        "version": "1.0.0",
        "codeowners": ["@tester"],
        "config_flow": True,
        "documentation": f"https://github.com/tester/{domain}",
        "issue_tracker": f"https://github.com/tester/{domain}/issues",
        "iot_class": "local_polling",
        "integration_type": "device",
        "categories": categories if categories is not None else ["computers_network"],
    }
    (int_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (int_dir / "__init__.py").write_text(
        "async def async_setup_entry(hass, entry):\n    return True\n\n"
        "async def async_unload_entry(hass, entry):\n    return True\n",
        encoding="utf-8",
    )
    (int_dir / "config_flow.py").write_text("class AcmeFlow:\n    pass\n", encoding="utf-8")
    (int_dir / "brand").mkdir()
    (int_dir / "brand" / "icon.png").write_bytes(_make_png(256, 256))
    (int_dir / "translations").mkdir()
    (int_dir / "translations" / "en.json").write_text(json.dumps({"config": {"step": {"user": {"title": "Setup"}}}}), encoding="utf-8")
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "hacs.yaml").write_text("steps:\n  - uses: hacs/action@main\n    with:\n      category: integration\n", encoding="utf-8")
    (wf / "hassfest.yaml").write_text("steps:\n  - uses: home-assistant/actions/hassfest@master\n", encoding="utf-8")
    return int_dir


def test_clean_minimal_integration_passes_hacs_profile(tmp_path: Path) -> None:
    _write_min_integration(tmp_path)
    report = scan_repository(tmp_path, profile=Profile.HACS)
    assert report.passed, [f"{f.rule_id}: {f.message}" for f in report.findings]


def test_brand_duplicate_and_wrong_size_detected(tmp_path: Path) -> None:
    int_dir = _write_min_integration(tmp_path)
    icon_bytes = _make_png(256, 256)
    (int_dir / "brand" / "icon.png").write_bytes(icon_bytes)
    (int_dir / "brand" / "dark_icon.png").write_bytes(icon_bytes)
    (int_dir / "brand" / "icon@2x.png").write_bytes(_make_png(400, 400))
    report = scan_repository(tmp_path, profile=Profile.HACS)
    ids = {f.rule_id for f in report.findings}
    assert "HACS-BRAND-007" in ids
    assert "HACS-BRAND-005" in ids


def test_missing_categories_and_core_domain_conflict(tmp_path: Path) -> None:
    int_dir = _write_min_integration(tmp_path, domain="mqtt")
    mpath = int_dir / "manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    del manifest["categories"]
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    report = scan_repository(tmp_path, profile=Profile.HACS)
    ids = {f.rule_id for f in report.findings}
    assert "HACS-META-068" in ids
    assert "HACS-META-075" in ids


def test_translations_ref_key_and_workflow_injection(tmp_path: Path) -> None:
    int_dir = _write_min_integration(tmp_path)
    (int_dir / "translations" / "en.json").write_text(
        json.dumps({"config": {"step": {"user": {"title": "[%key:common::config_flow::data::host%]"}}}}),
        encoding="utf-8",
    )
    (tmp_path / ".github" / "workflows" / "ci.yaml").write_text(
        "steps:\n  - run: |\n      ruff check . --fix\n      echo ${{ github.event.pull_request.head.ref }}\n",
        encoding="utf-8",
    )
    (tmp_path / ".github" / "workflows" / "hacs.yaml").write_text(
        "steps:\n  - uses: hacs/action@main\n    with:\n      category: integration\n      ignore: brands\n",
        encoding="utf-8",
    )
    report = scan_repository(tmp_path, profile=Profile.HACS)
    ids = {f.rule_id for f in report.findings}
    assert "HACS-TRANS-005" in ids
    assert "HACS-WF-002" in ids
    assert "HACS-WF-003" in ids
    assert "HACS-WF-004" in ids


def test_all_other_hacs_categories(tmp_path: Path) -> None:
    # Plugin without image
    plug = tmp_path / "my-card"
    plug.mkdir()
    (plug / "hacs.json").write_text(json.dumps({"name": "My Card"}), encoding="utf-8")
    (plug / "README.md").write_text("# My Card\n", encoding="utf-8")
    (plug / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...", encoding="utf-8")
    (plug / "my-card.js").write_text("console.log('ok');", encoding="utf-8")
    (plug / ".github" / "workflows").mkdir(parents=True)
    (plug / ".github" / "workflows" / "hacs.yaml").write_text("uses: hacs/action@main\n", encoding="utf-8")
    pr = scan_repository(plug, category=Category.PLUGIN)
    assert "HACS-META-031" in {f.rule_id for f in pr.findings}

    # python_script with forbidden import
    ps = tmp_path / "my-script"
    (ps / "python_scripts").mkdir(parents=True)
    (ps / "hacs.json").write_text(json.dumps({"name": "My Script"}), encoding="utf-8")
    (ps / "README.md").write_text("# Script\n", encoding="utf-8")
    (ps / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...", encoding="utf-8")
    (ps / "python_scripts" / "demo.py").write_text("import os\n", encoding="utf-8")
    psr = scan_repository(ps, category=Category.PYTHON_SCRIPT)
    assert "HACS-META-058" in {f.rule_id for f in psr.findings}

    # theme with !secret
    th = tmp_path / "my-theme"
    (th / "themes").mkdir(parents=True)
    (th / "hacs.json").write_text(json.dumps({"name": "My Theme"}), encoding="utf-8")
    (th / "README.md").write_text("# Theme\n![preview](preview.png)\n", encoding="utf-8")
    (th / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...", encoding="utf-8")
    (th / "themes" / "dark.yaml").write_text("my_theme:\n  token: !secret foo\n", encoding="utf-8")
    thr = scan_repository(th, category=Category.THEME)
    assert "HACS-META-043" in {f.rule_id for f in thr.findings}

    # template with zip_release
    tpl = tmp_path / "my-tpl"
    tpl.mkdir()
    (tpl / "hacs.json").write_text(json.dumps({"name": "My Tpl", "filename": "demo.jinja", "zip_release": True}), encoding="utf-8")
    (tpl / "demo.jinja").write_text("{{ 1 + 1 }}\n", encoding="utf-8")
    (tpl / "README.md").write_text("# Tpl\n", encoding="utf-8")
    (tpl / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...", encoding="utf-8")
    tplr = scan_repository(tpl, category=Category.TEMPLATE)
    assert "HACS-META-015" in {f.rule_id for f in tplr.findings}

    # appdaemon missing .py
    ad = tmp_path / "my-ad"
    (ad / "apps" / "only_app").mkdir(parents=True)
    (ad / "hacs.json").write_text(json.dumps({"name": "My AD"}), encoding="utf-8")
    (ad / "README.md").write_text("# AD\n", encoding="utf-8")
    (ad / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software...", encoding="utf-8")
    adr = scan_repository(ad, category=Category.APPDAEMON)
    assert "HACS-META-052" in {f.rule_id for f in adr.findings}


def test_multisignal_plugin_detection_and_mismatch(tmp_path: Path) -> None:
    # Unbuilt frontend repo with package.json (no dist/*.js yet) detects as plugin.
    from hacs_conformance.utils import detect_repo_profile

    fe = tmp_path / "future-card"
    fe.mkdir()
    (fe / "package.json").write_text('{"name": "future-card"}\n', encoding="utf-8")
    (fe / "src").mkdir()
    (fe / "src" / "index.ts").write_text("export {};\n", encoding="utf-8")
    prof = detect_repo_profile(fe)
    assert prof.category == Category.PLUGIN
    assert prof.has_frontend_js is True
    assert prof.has_package_json is True

    # Workflow claiming plugin on an integration repo triggers HACS-META-003.
    integ = tmp_path / "mismatch-int"
    _write_min_integration(integ)
    (integ / ".github" / "workflows" / "hacs.yaml").write_text(
        "steps:\n  - uses: hacs/action@main\n    with:\n      category: plugin\n",
        encoding="utf-8",
    )
    rep = scan_repository(integ, profile=Profile.HACS)
    assert "HACS-META-003" in {f.rule_id for f in rep.findings}
    assert "python_ast" in rep.active_suites
    assert "frontend_js (no frontend JS/TS)" in rep.skipped_suites


def test_reusable_hacs_common_workflow_satisfies_wf_and_ci(tmp_path: Path) -> None:
    integ = tmp_path / "common-int"
    _write_min_integration(integ)
    wf_dir = integ / ".github" / "workflows"
    for existing in wf_dir.glob("*.yaml"):
        existing.unlink()
    (wf_dir / "ci.yaml").write_text(
        "name: HACS Common Checks\n"
        "on: [push]\n"
        "jobs:\n"
        "  checks:\n"
        "    uses: OtisPresley/.github/.github/workflows/hacs-common.yaml@main\n"
        "    with:\n"
        "      profile: strict\n",
        encoding="utf-8",
    )
    rep = scan_repository(integ, category=Category.INTEGRATION, profile=Profile.STRICT)
    ids = {f.rule_id for f in rep.findings}
    assert "HACS-WF-005" not in ids
    assert "HACS-WF-006" not in ids
    assert "HACS-ORG-004" not in ids


def test_workflow_node20_action_majors_flagged(tmp_path: Path) -> None:
    integ = tmp_path / "node20-int"
    _write_min_integration(integ)
    wf = integ / ".github" / "workflows" / "ci.yaml"
    wf.write_text(
        "steps:\n"
        "  - uses: actions/checkout@v4\n"
        "  - uses: actions/setup-python@v5\n"
        "  - uses: actions/github-script@v7\n"
        "  - uses: actions/upload-artifact@v5\n"
        "  - uses: actions/cache@v4\n",
        encoding="utf-8",
    )
    rep = scan_repository(integ, category=Category.INTEGRATION, profile=Profile.HACS)
    wf007 = [f for f in rep.findings if f.rule_id == "HACS-WF-007"]
    assert len(wf007) == 5
    assert all(f.severity == Severity.WARNING for f in wf007)
    assert rep.passed
    gh_out = format_github(SuiteReport(profile=Profile.HACS, repos=[rep]))
    assert "::warning " in gh_out
    assert "::error " not in gh_out

    wf.write_text(
        "steps:\n"
        "  - uses: actions/checkout@v5\n"
        "  - uses: actions/checkout@v7\n"
        "  - uses: actions/setup-python@v6\n"
        "  - uses: actions/setup-python@v7\n"
        "  - uses: actions/github-script@v8\n"
        "  - uses: actions/github-script@v9\n"
        "  - uses: actions/upload-artifact@v6\n"
        "  - uses: actions/upload-artifact@v7\n"
        "  - uses: actions/cache@v5\n"
        "  - uses: actions/cache@v6\n",
        encoding="utf-8",
    )
    rep_clean = scan_repository(integ, category=Category.INTEGRATION, profile=Profile.HACS)
    assert not any(f.rule_id == "HACS-WF-007" for f in rep_clean.findings)
