# HACS Conformance: Home Assistant & HACS Quality Gate

[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-41BDF5?logo=home-assistant&logoColor=white&style=flat)](https://www.home-assistant.io/)
[![Validates HACS](https://img.shields.io/badge/Validates-6%20HACS%20Categories-41BDF5.svg)](https://hacs.xyz)
[![License: MIT](https://img.shields.io/badge/License-MIT-e0b416.svg)](https://github.com/OtisPresley/hacs-conformance/blob/main/LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/OtisPresley/hacs-conformance/ci.yaml?branch=main&label=CI)](https://github.com/OtisPresley/hacs-conformance/actions/workflows/ci.yaml)
[![Upstream Drift](https://img.shields.io/github/actions/workflow/status/OtisPresley/hacs-conformance/upstream-drift.yaml?branch=main&label=Upstream%20Drift)](https://github.com/OtisPresley/hacs-conformance/actions/workflows/upstream-drift.yaml)

**HACS Conformance** is a strict, zero-bloat static conformance checker and GitHub Composite Action covering **all 6 HACS categories** (`integration`, `plugin`, `theme`, `template`, `appdaemon`, `python_script`), Home Assistant Marketplace (2026.11+), security reviewer guidelines (`contributors.home-assistant.io/security/`), Integration Quality Scale (IQS) rules, 2024–2027 Home Assistant API deprecations, frontend XSS hygiene, and cross-repository uniformity.

If any **error** finding is detected, the command and GitHub Action fail (exit code `1`, `::error::` annotations). Advisory **warning** checks (`HACS-WF-007`, `HACS-IQS-008`, `HACS-ORG-010`, `HACS-ORG-011`) emit `::warning::` annotations and Step Summary details without failing CI unless `--fail-on-warnings` / `fail_on_warnings: "true"` is set.

---

## 📖 Table of Contents

- [✨ Core Highlights](#-core-highlights)
- [🛡️ Profiles & Rule Suites](#️-profiles--rule-suites)
- [📦 Usage](#-usage)
  - [CLI Usage](#cli-usage)
  - [GitHub Action Usage](#github-action-usage)
  - [HACS Default Catalog Submissions](#hacs-default-catalog-submissions)
  - [Auto-Detection & Hybrid Capability Routing](#auto-detection--hybrid-capability-routing)
- [🔄 Upstream Drift Tracking](#-upstream-drift-tracking)
- [🔧 Troubleshooting & Support](#-troubleshooting--support)
- [💬 Community & Project Links](#-community--project-links)

---

## ✨ Core Highlights

- 🎯 **All 6 HACS Categories**: Auto-detects `integration`, `plugin`, `theme`, `template`, `appdaemon`, and `python_script` repositories with hybrid JS/TS capability routing.
- 🕵️ **Transitive Async & Event-Loop Scanner**: Package-wide Python AST call-graph analyzer catches blocking I/O, missing `@callback` decorators, and unsafe background loops.
- 🔒 **Security & Isolation Gate**: Flags auth bypasses, `/config/www` media writes, missing `@websocket_api.require_admin`, unsafe subprocess/eval/pickle calls, direct HTTP clients, secret exposure, and core/foreign `.storage` access.
- 📏 **IQS & 2024–2027 Deprecation Coverage**: Checks `async_unload_entry`, reauth/migration hooks, `unique_id` duplicate aborts, and removed HA APIs (including 2026.8+ single-`config_entry_id` Device Registry rules).
- 🛡️ **Frontend XSS & Broken Asset Checks**: Scans JS/TS cards for unescaped `innerHTML`, inline `on*` handlers, deprecated HA UI elements, and broken local README image links.
- 🧭 **Cross-Repo Visual & Structural Uniformity**: Strict mode detects outlier heading styles, H1 title suffixes, badge rows, core README sections, support footers, and companion Wiki navigation across sibling repositories without imposing hardcoded rules on single external repos.
- 🔄 **Automated Upstream Drift Monitoring**: Weekly GitHub Actions check hashes official HA/HACS docs and validator scripts, opening or auto-closing a single `upstream-drift` issue.

---

## 🛡️ Profiles & Rule Suites

### `--profile hacs` *(Universal — shareable for any HACS repo)*

- **`HACS-META`**: Repository layout for all 6 categories, `hacs.json`, `manifest.json` (including 2026 `categories` & `connectivity`), OSI `LICENSE`, repo size/file limits, same-repo docs/issue URLs, core domain conflicts, and HACS-default-first README install instructions.
- **`HACS-BRAND`**: Strict `brand/` PNG existence, allowed filenames, IHDR dimensions, `@2x` pairing, and redundant fallback duplicate-hash detection.
- **`HACS-TRANS`**: `translations/en.json` completeness, zero unexpanded `[%key:...%]` references, placeholder/HTML checks, `icons.json` schema, and `services.yaml` checks (including removed `2026.11` `device` filter).
- **`HACS-WF`**: GitHub Actions script-injection checks, `ruff --fix` guard, and required `hacs/action` / `hassfest` workflows (no `ignore:`).
- **`HACS-ASYNC`**: Package-wide transitive Python AST call-graph blocking I/O detection, missing `@callback`, and background loop checks.
- **`HACS-SEC`**: `HomeAssistantView.requires_auth = False`, `/config/www` media writes, missing `@websocket_api.require_admin`, `eval`/`exec`/`shell=True`/`pickle`, direct `aiohttp.ClientSession`/`httpx.AsyncClient`, cleartext secret config-flow fields, `diagnostics.py` redaction, raw `call.data`/`entry.data` logging, and self-domain tool allowlists.
- **`HACS-ISO`**: User YAML writes, Core/foreign `.storage` access, `SUPERVISOR_TOKEN` add-on manipulation, `hass.states.async_set` spoofing, and unguarded `remove_extra_js_url`.
- **`HACS-IQS`**: `async_unload_entry`, `async_step_reauth` on `ConfigEntryAuthFailed`, `async_migrate_entry` when `VERSION > 1`, `unique_id` duplicate aborts, direct `entry.data`/`entry.options` mutations, runtime `assert`, bare `except:`.
- **`HACS-DEP`**: 2024–2027 Home Assistant deprecations and removals (including the 2026.8+ single-`config_entry_id` Device Registry overhaul).
- **`HACS-FE`**: Frontend JS/TS XSS checks (`innerHTML`/`insertAdjacentHTML`, inline `on*` handlers, `eval`/`new Function`, `<ha-markdown allow-svg>`), expiring `media_source` URLs, cross-repo `documentationURL`, and removed/deprecated HA frontend elements & WS commands.

### `--profile strict` *(Internal & cross-repo consistency, extends `hacs`)*

- **`HACS-ORG`**: `translations/`-only policy (forbids `strings.json`), multi-locale key parity, standard root files (`ruff.toml`, `CHANGELOG.md`, tracked `tests/`), CI running `ruff check` + `pytest`, clean `.github/ISSUE_TEMPLATE/`, version sync, badge/domain/ToC-anchor/local-image integrity, internal & cross-repo README branding consistency (H1 suffix, badge row, heading style/naming, core sections, support footer), and Wiki link/navigation consistency.

---

## 📦 Usage

### CLI Usage

```bash
# Universal HACS checks (exit 0 = pass, 1 = findings)
python3 -m hacs_conformance /path/to/repo --profile hacs

# Full strict uniformity checks + Markdown report
python3 -m hacs_conformance /path/to/repo1 /path/to/repo2 --profile strict --format markdown --output report.md

# Fail on advisory warnings as well as errors
python3 -m hacs_conformance /path/to/repo --profile strict --fail-on-warnings
```

---

### GitHub Action Usage

```yaml
name: HACS Conformance

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: OtisPresley/hacs-conformance@v1
        with:
          category: auto   # auto-detects integration/plugin/theme/template/appdaemon/python_script + hybrid JS
          profile: hacs    # or 'strict' for repo/README/Wiki uniformity
```

---

### HACS Default Catalog Submissions

Drop this job into `hacs/default/.github/workflows/checks.yml` (after cloning the submitted PR repository to `/tmp/repositories/addition`) to run all universal checks automatically on every catalog submission with detailed **Why It Fails**, code snippet, fix example, and doc links in the PR step summary:

```yaml
  conformance:
    runs-on: ubuntu-latest
    name: HACS Conformance
    needs: preflight
    if: needs.preflight.outputs.run_type == 'new-repository'
    steps:
      - name: Clone new addition
        run: git clone --depth 1 "https://github.com/${{ needs.preflight.outputs.repository }}" /tmp/repositories/addition
      - name: Run HACS Conformance
        uses: OtisPresley/hacs-conformance@v1
        with:
          path: /tmp/repositories/addition
          category: ${{ needs.preflight.outputs.category }}
          profile: hacs
```

---

### Auto-Detection & Hybrid Capability Routing

```bash
# Inspect detected category and capabilities as JSON (exit 0)
python3 -m hacs_conformance /path/to/repo --detect-only
```

---

## 🔄 Upstream Drift Tracking

```bash
# Pre-release deterministic upstream doc & validator drift check (exit 0 = clean, 2 = upstream changed)
python3 -m hacs_conformance --check-upstream-docs
python3 -m hacs_conformance --check-upstream-docs --format markdown --output drift-report.md
python3 -m hacs_conformance --update-upstream-lock
```

> High-churn core-only `script/hassfest/` files (`quality_scale.py`, `requirements.py`, `codeowners.py`, `core_files.py`, `docker.py`, `mypy_config.py`) are excluded from drift tracking so alerts focus on custom-integration validator and doc changes. The weekly `upstream-drift.yaml` workflow automatically opens/updates (and auto-closes when synced) a single `upstream-drift` GitHub issue when drift is detected.

---

## 🔧 Troubleshooting & Support

### Common Issues Quick Guide

- **Exit code `2` on `--check-upstream-docs`**: Upstream HA/HACS docs or validator scripts changed — review the printed Markdown diff, update any affected rules, and refresh the lockfile with `--update-upstream-lock`.
- **Single-repo scan doesn't enforce README naming**: Intentional — cross-repo `HACS-ORG-010` branding checks only compare against the observed majority when **2 or more** repositories are scanned together.
- **Advisory warnings in CI**: Rules such as `HACS-ORG-010` and `HACS-ORG-011` emit warnings without blocking CI unless `--fail-on-warnings` / `fail_on_warnings: "true"` is set.

---

## 💬 Community & Project Links

- 🐞 **[GitHub Issues](https://github.com/OtisPresley/hacs-conformance/issues)**: Report false positives, bugs, or rule requests.
- 📦 **[Releases](https://github.com/OtisPresley/hacs-conformance/releases)**: Action tags and release notes.
- 📄 **[License](https://github.com/OtisPresley/hacs-conformance/blob/main/LICENSE)**: MIT License.

---

If you find this tool useful and want to support its ongoing development:

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/OtisPresley)
[![Buy Me a Coffee](https://img.shields.io/badge/Support-Buy%20Me%20a%20Coffee-orange)](https://www.buymeacoffee.com/OtisPresley)
[![Donate via PayPal](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/OtisPresley)
