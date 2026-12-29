# HACS Conformance

Strict, zero-bloat static conformance checker and GitHub Composite Action covering **all 6 HACS categories** (`integration`, `plugin`, `theme`, `template`, `appdaemon`, `python_script`), Home Assistant Marketplace (2026.11+), security/reviewer guidelines (`contributors.home-assistant.io/security/`), Integration Quality Scale (IQS) rules, 2024–2027 Home Assistant API deprecations, frontend XSS hygiene, and optional cross-repository uniformity.

If any **error** finding is detected, the command and GitHub Action fail (exit code `1`, `::error::` annotations). Advisory **warning** checks (such as `HACS-WF-007`, `HACS-IQS-008`, `HACS-ORG-010`, and `HACS-ORG-011`) notify developers via `::warning::` annotations and the Step Summary without failing CI (exit code `0`) unless `--fail-on-warnings` / `fail_on_warnings: "true"` is set.

## Profiles

- **`--profile hacs` (Universal — shareable for any HACS repo):**
  - `HACS-META`: Repository layout for all 6 categories, `hacs.json`, `manifest.json` (including 2026 `categories` & `connectivity`), OSI `LICENSE`, repo size/file limits, same-repo docs/issue URLs, core domain conflicts, and HACS-default-first README install instructions.
  - `HACS-BRAND`: Strict `brand/` PNG existence, allowed filenames, IHDR dimensions, `@2x` pairing, and redundant fallback duplicate-hash detection.
  - `HACS-TRANS`: `translations/en.json` completeness, zero unexpanded `[%key:...%]` references, placeholder/HTML checks, `icons.json` schema, and `services.yaml` checks (including removed `2026.11` `device` filter).
  - `HACS-WF`: GitHub Actions script-injection checks, `ruff --fix` guard, and required `hacs/action` / `hassfest` workflows (no `ignore:`).
  - `HACS-ASYNC`: Package-wide transitive Python AST call-graph blocking I/O detection, missing `@callback`, and background loop checks.
  - `HACS-SEC`: `HomeAssistantView.requires_auth = False`, `/config/www` media writes, missing `@websocket_api.require_admin`, `eval`/`exec`/`shell=True`/`pickle`, direct `aiohttp.ClientSession`/`httpx.AsyncClient`, cleartext secret config-flow fields, `diagnostics.py` redaction, raw `call.data`/`entry.data` logging, and self-domain tool allowlists.
  - `HACS-ISO`: User YAML writes, Core/foreign `.storage` access, `SUPERVISOR_TOKEN` add-on manipulation, `hass.states.async_set` spoofing, and unguarded `remove_extra_js_url`.
  - `HACS-IQS`: `async_unload_entry`, `async_step_reauth` on `ConfigEntryAuthFailed`, `async_migrate_entry` when `VERSION > 1`, `unique_id` duplicate aborts, direct `entry.data`/`entry.options` mutations, runtime `assert`, bare `except:`.
  - `HACS-DEP`: 2024–2027 Home Assistant deprecations and removals (including the 2026.8+ single-`config_entry_id` Device Registry overhaul).
  - `HACS-FE`: Frontend JS/TS XSS checks (`innerHTML`/`insertAdjacentHTML`, inline `on*` handlers, `eval`/`new Function`, `<ha-markdown allow-svg>`), expiring `media_source` URLs, cross-repo `documentationURL`, and removed/deprecated HA frontend elements & WS commands.
- **`--profile strict` (Internal & cross-repo consistency, extends `hacs`):**
  - `HACS-ORG`: `translations/`-only policy (forbids `strings.json`), multi-locale key parity, standard root files (`ruff.toml`, `CHANGELOG.md`, tracked `tests/`), CI running `ruff check` + `pytest`, clean `.github/ISSUE_TEMPLATE/`, version sync, badge/domain/ToC-anchor integrity, internal & cross-repo README heading consistency (no hardcoded naming forced on single repos), and Wiki link/navigation consistency.

## CLI Usage

```bash
# Universal HACS checks (exit 0 = pass, 1 = findings)
python3 -m hacs_conformance /path/to/repo --profile hacs

# Full strict uniformity checks + Markdown report
python3 -m hacs_conformance /path/to/repo1 /path/to/repo2 --profile strict --format markdown --output report.md

# Pre-release deterministic upstream doc & validator drift check (exit 0 = clean, 2 = upstream changed)
python3 -m hacs_conformance --check-upstream-docs
python3 -m hacs_conformance --check-upstream-docs --format markdown --output drift-report.md
python3 -m hacs_conformance --update-upstream-lock
```

> High-churn core-only `script/hassfest/` files (`quality_scale.py`, `requirements.py`, `codeowners.py`, `core_files.py`, `docker.py`, `mypy_config.py`) are excluded from drift tracking so alerts focus on custom-integration validator and doc changes. The weekly `upstream-drift.yaml` workflow automatically opens/updates (and auto-closes when synced) a single `upstream-drift` GitHub issue when drift is detected.

## GitHub Action Usage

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

## Using in `hacs/default` (HACS Catalog Submissions)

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

## Auto-Detection & Hybrid Capability Routing

```bash
# Inspect detected category and capabilities as JSON (exit 0)
python3 -m hacs_conformance /path/to/repo --detect-only
```

## License

MIT — see [LICENSE](LICENSE).
