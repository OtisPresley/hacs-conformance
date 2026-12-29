"""Command-line interface and scan orchestrator for hacs-conformance."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import check_frontend_js, check_meta, check_org_strict, check_python_ast
from .models import (
    Category,
    Profile,
    RepoReport,
    SuiteReport,
    format_github,
    format_json,
    format_markdown,
    format_text,
)
from .upstream_sync import check_upstream_drift, format_drift_report, update_upstream_lock
from .utils import DEFAULT_LOCK_PATH, detect_repo_profile


def scan_repository(
    repo_path: Path,
    *,
    category: Category | None = None,
    profile: Profile = Profile.HACS,
    wiki_path: Path | None = None,
    check_remote: bool = False,
) -> RepoReport:
    """Run all applicable conformance suites against a single repository."""
    resolved = repo_path.resolve()
    detected = detect_repo_profile(resolved)
    cat = category or detected.category
    reason = f"explicit --category {cat.value}" if category else detected.reason

    active_suites = ["meta"]
    skipped_suites: list[str] = []

    report = RepoReport(
        repo_name=resolved.name,
        repo_path=resolved,
        category=cat,
        profile=profile,
        detection_reason=reason,
        capabilities=detected.capabilities,
        active_suites=active_suites,
        skipped_suites=skipped_suites,
    )

    check_meta.run(resolved, cat, report, check_remote=check_remote)

    if cat in (Category.INTEGRATION, Category.APPDAEMON) and detected.has_python:
        active_suites.append("python_ast")
        check_python_ast.run(resolved, cat, report)
    else:
        skipped_suites.append("python_ast (no integration/appdaemon Python)")

    if detected.has_frontend_js:
        active_suites.append("frontend_js")
        check_frontend_js.run(resolved, cat, report)
    else:
        skipped_suites.append("frontend_js (no frontend JS/TS)")

    if profile == Profile.STRICT:
        active_suites.append("org_strict")
        check_org_strict.run(resolved, cat, report, wiki_path=wiki_path)
    else:
        skipped_suites.append("org_strict (profile=hacs)")

    return report


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="hacs-conformance",
        description="Unconditional HACS, Home Assistant Marketplace, Security, IQS & Deprecation conformance checker.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="One or more repository directories to scan.",
    )
    parser.add_argument(
        "--category",
        default="auto",
        choices=["auto", *[c.value for c in Category]],
        help="HACS category override (default: auto).",
    )
    parser.add_argument(
        "--profile",
        default=Profile.HACS.value,
        choices=[p.value for p in Profile],
        help="Validation profile: 'hacs' (universal) or 'strict' (adds org uniformity).",
    )
    parser.add_argument(
        "--wiki-path",
        type=Path,
        default=None,
        help="Explicit companion Wiki repo directory (only applies with single repo path).",
    )
    parser.add_argument(
        "--check-remote",
        action="store_true",
        help="Query live remote endpoints (e.g. next.home-assistant.io/integrations.json).",
    )
    parser.add_argument(
        "--fail-on-warnings",
        action="store_true",
        help="Exit with code 1 if any non-blocking warning annotation is reported.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        default="text",
        choices=["text", "markdown", "json", "github"],
        help="Report output format.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write formatted report to a file instead of stdout.",
    )
    parser.add_argument(
        "--json-summary-file",
        type=Path,
        default=None,
        help="Write compact JSON summary counts to this file (used by GitHub Action).",
    )
    parser.add_argument(
        "--update-upstream-lock",
        action="store_true",
        help="Snapshot live upstream HACS/HA documentation & validator git trees.",
    )
    parser.add_argument(
        "--check-upstream-docs",
        action="store_true",
        help="Check upstream HACS/HA docs & validators against lockfile (exit 2 on drift).",
    )
    parser.add_argument(
        "--detect-only",
        action="store_true",
        help="Auto-detect HACS category and hybrid capabilities as JSON and exit 0.",
    )
    parser.add_argument(
        "--lock-file",
        type=Path,
        default=DEFAULT_LOCK_PATH,
        help="Path to upstream_docs_lock.json.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint. Exit codes: 0 = pass, 1 = findings, 2 = upstream drift."""
    args = build_parser().parse_args(argv)

    if args.update_upstream_lock:
        lock = update_upstream_lock(args.lock_file)
        total_files = sum(len(s["files"]) for s in lock["sources"].values())
        print(
            f"Updated {args.lock_file}: locked {total_files} files across "
            f"{len(lock['sources'])} upstream repositories."
        )
        for repo, meta in lock["sources"].items():
            print(f"  - {repo} ({meta['branch']}): {len(meta['files'])} files")
        if not args.paths:
            return 0

    if args.check_upstream_docs:
        has_drift, diffs = check_upstream_drift(args.lock_file)
        rendered = format_drift_report(diffs, markdown=(args.output_format == "markdown"))
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        if has_drift:
            return 2
        if not args.paths:
            return 0

    if args.detect_only:
        if not args.paths:
            print("Error: --detect-only requires a repository path.", file=sys.stderr)
            return 1
        target = args.paths[0].resolve()
        print(json.dumps(detect_repo_profile(target).to_dict(), indent=2))
        return 0

    if not args.paths:
        print("Error: provide at least one repository path (or --update-upstream-lock / --check-upstream-docs).", file=sys.stderr)
        return 1

    profile = Profile(args.profile)
    cat_override = None if args.category == "auto" else Category(args.category)

    suite = SuiteReport(profile=profile)
    for target in args.paths:
        wiki = args.wiki_path if len(args.paths) == 1 else None
        suite.repos.append(
            scan_repository(
                target,
                category=cat_override,
                profile=profile,
                wiki_path=wiki,
                check_remote=args.check_remote,
            )
        )

    if profile == Profile.STRICT and len(suite.repos) > 1:
        check_org_strict.check_cross_repo_consistency(suite)

    overall_passed = suite.passed and (not args.fail_on_warnings or suite.total_warnings == 0)

    if args.json_summary_file:
        args.json_summary_file.write_text(
            json.dumps(
                {
                    "passed": overall_passed,
                    "total_findings": suite.total_findings,
                    "total_errors": suite.total_errors,
                    "total_warnings": suite.total_warnings,
                    "repos": {r.repo_name: len(r.findings) for r in suite.repos},
                }
            ),
            encoding="utf-8",
        )

    formatter = {
        "text": format_text,
        "markdown": format_markdown,
        "json": format_json,
        "github": format_github,
    }[args.output_format]
    rendered = formatter(suite)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 0 if overall_passed else 1
