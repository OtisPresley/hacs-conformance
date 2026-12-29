"""Core data models and developer-grade report formatters for hacs-conformance."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from .rules_catalog import get_rule_guidance


class Category(StrEnum):
    """Supported HACS repository categories."""

    INTEGRATION = "integration"
    PLUGIN = "plugin"
    THEME = "theme"
    TEMPLATE = "template"
    APPDAEMON = "appdaemon"
    PYTHON_SCRIPT = "python_script"


class Profile(StrEnum):
    """Conformance validation profiles."""

    HACS = "hacs"
    STRICT = "strict"


class Severity(StrEnum):
    """Finding severity: errors fail CI; warnings notify without failing by default."""

    ERROR = "error"
    WARNING = "warning"


GROUP_LABELS: dict[str, str] = {
    "META": "Structure, Manifest & Metadata",
    "BRAND": "Brand Images",
    "TRANS": "Translations, Icons & Services",
    "WF": "GitHub Actions Workflows",
    "ASYNC": "Async Event-Loop & Callbacks",
    "SEC": "Security, Auth & Secrets",
    "ISO": "Core, Storage & Registry Isolation",
    "IQS": "Integration Quality Scale & Lifecycle",
    "DEP": "2024-2027 HA API Deprecations",
    "FE": "Frontend JS Security & Modern APIs",
    "ORG": "Strict Org Uniformity, README & Wiki",
}


@dataclass(frozen=True)
class Finding:
    """Single conformance finding (`error` fails CI; `warning` notifies non-blockingly)."""

    rule_id: str
    group: str
    repo: str
    file: str
    line: int
    col: int
    message: str
    remediation: str
    doc_url: str
    severity: Severity = Severity.ERROR
    why: str = ""
    snippet: str = ""
    fix_example: str = ""
    doc_title: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize finding to a JSON-compatible dict."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "group": self.group,
            "repo": self.repo,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "message": self.message,
            "why": self.why,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "fix_example": self.fix_example,
            "doc_title": self.doc_title,
            "doc_url": self.doc_url,
        }


def _read_snippet(repo_path: Path, rel_file: str, line: int) -> str:
    """Read a single trimmed source line for developer context."""
    if line < 1 or not rel_file or rel_file.startswith(("..", ".")):
        return ""
    target = repo_path / rel_file
    if not target.is_file():
        return ""
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if line > len(lines):
        return ""
    text = lines[line - 1].strip()
    return text[:157] + "..." if len(text) > 160 else text


@dataclass
class RepoReport:
    """Conformance scan report for a single repository."""

    repo_name: str
    repo_path: Path
    category: Category
    profile: Profile
    detection_reason: str = ""
    capabilities: list[str] = field(default_factory=list)
    active_suites: list[str] = field(default_factory=list)
    skipped_suites: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        """Return blocking error-severity findings."""
        return [f for f in self.findings if f.severity == Severity.ERROR]

    @property
    def warnings(self) -> list[Finding]:
        """Return non-blocking warning-severity findings."""
        return [f for f in self.findings if f.severity == Severity.WARNING]

    @property
    def passed(self) -> bool:
        """Return True iff zero blocking errors were detected."""
        return len(self.errors) == 0

    def add(
        self,
        rule_id: str,
        group: str,
        file: str,
        message: str,
        remediation: str,
        doc_url: str,
        *,
        line: int = 1,
        col: int = 1,
        severity: Severity = Severity.ERROR,
        why: str | None = None,
        snippet: str | None = None,
        fix_example: str | None = None,
        doc_title: str | None = None,
    ) -> None:
        """Append an enriched finding to this report."""
        cat_why, cat_example, cat_title = get_rule_guidance(rule_id, group)
        resolved_line = max(1, line)
        resolved_snippet = snippet if snippet is not None else _read_snippet(self.repo_path, file, resolved_line)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                group=group,
                repo=self.repo_name,
                file=file,
                line=resolved_line,
                col=max(1, col),
                message=message,
                remediation=remediation,
                doc_url=doc_url,
                severity=severity,
                why=why if why is not None else cat_why,
                snippet=resolved_snippet,
                fix_example=fix_example if fix_example is not None else cat_example,
                doc_title=doc_title if doc_title is not None else cat_title,
            )
        )

    @property
    def hacs_findings(self) -> list[Finding]:
        """Return universal HACS/HA findings (everything except ORG)."""
        return [f for f in self.findings if f.group != "ORG"]

    @property
    def org_findings(self) -> list[Finding]:
        """Return strict org-uniformity findings."""
        return [f for f in self.findings if f.group == "ORG"]

    def to_dict(self) -> dict[str, object]:
        """Serialize repo report to a JSON-compatible dict."""
        return {
            "repo": self.repo_name,
            "path": str(self.repo_path),
            "category": self.category.value,
            "profile": self.profile.value,
            "detection_reason": self.detection_reason,
            "capabilities": self.capabilities,
            "active_suites": self.active_suites,
            "skipped_suites": self.skipped_suites,
            "passed": self.passed,
            "total_findings": len(self.findings),
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "hacs_findings_count": len(self.hacs_findings),
            "org_findings_count": len(self.org_findings),
            "counts_by_group": dict(sorted(Counter(f.group for f in self.findings).items())),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class SuiteReport:
    """Aggregated conformance report across one or more repositories."""

    profile: Profile
    repos: list[RepoReport] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        """Total findings (errors + warnings) across all scanned repositories."""
        return sum(len(r.findings) for r in self.repos)

    @property
    def total_errors(self) -> int:
        """Total blocking errors across all scanned repositories."""
        return sum(len(r.errors) for r in self.repos)

    @property
    def total_warnings(self) -> int:
        """Total non-blocking warnings across all scanned repositories."""
        return sum(len(r.warnings) for r in self.repos)

    @property
    def passed(self) -> bool:
        """Return True iff every repository passed with zero blocking errors."""
        return all(r.passed for r in self.repos)

    def to_dict(self) -> dict[str, object]:
        """Serialize full suite report to a JSON-compatible dict."""
        return {
            "profile": self.profile.value,
            "passed": self.passed,
            "total_findings": self.total_findings,
            "total_errors": self.total_errors,
            "total_warnings": self.total_warnings,
            "repos": [r.to_dict() for r in self.repos],
        }


def _escape_gh_cmd(value: str) -> str:
    """Escape a string for GitHub Actions workflow command data."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(value: str) -> str:
    """Escape a property value for GitHub Actions workflow commands."""
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def format_text(suite: SuiteReport) -> str:
    """Render suite report as detailed developer-friendly plain text."""
    lines: list[str] = []
    for repo in suite.repos:
        if repo.passed and repo.warnings:
            status = f"PASS (with {len(repo.warnings)} warning(s))"
        elif repo.passed:
            status = "PASS"
        else:
            status = "FAIL"
        lines.append(
            f"=== {repo.repo_name} ({repo.category.value}, profile={repo.profile.value}) — "
            f"{status} ({len(repo.errors)} errors, {len(repo.warnings)} warnings) ==="
        )
        if repo.detection_reason or repo.capabilities:
            lines.append(f"  Detected: {repo.category.value} ({repo.detection_reason or 'explicit'})")
            lines.append(f"  Capabilities: {', '.join(repo.capabilities) or 'none'}")
            lines.append(f"  Active suites: {', '.join(repo.active_suites) or 'none'}")
            lines.append(f"  Skipped suites: {', '.join(repo.skipped_suites) or 'none'}")
        for f in sorted(repo.findings, key=lambda x: (x.group, x.rule_id, x.file, x.line)):
            lines.append(f"  [{f.severity.value.upper()}][{f.rule_id}] {f.file}:{f.line}")
            lines.append(f"    Issue: {f.message}")
            if f.snippet:
                lines.append(f"    Code:  {f.snippet}")
            if f.why:
                lines.append(f"    Why:   {f.why}")
            lines.append(f"    Fix:   {f.remediation}")
            if f.fix_example:
                ex_first = f.fix_example.splitlines()[0]
                lines.append(f"    Ex:    {ex_first}")
            if f.doc_url:
                label = f.doc_title or "Documentation"
                lines.append(f"    Docs:  {label} ({f.doc_url})")
    lines.append("")
    lines.append(
        f"Summary: {'PASS' if suite.passed else 'FAIL'} — "
        f"{suite.total_errors} error(s), {suite.total_warnings} warning(s) "
        f"({suite.total_findings} total finding(s)) across {len(suite.repos)} repo(s)."
    )
    return "\n".join(lines) + "\n"


def format_github(suite: SuiteReport) -> str:
    """Render findings as GitHub Actions ::error:: or ::warning:: annotations."""
    lines: list[str] = []
    for repo in suite.repos:
        for f in sorted(repo.findings, key=lambda x: (x.group, x.rule_id, x.file, x.line)):
            level = "warning" if f.severity == Severity.WARNING else "error"
            file_prop = _escape_gh_prop(f.file)
            title_prop = _escape_gh_prop(f"{f.rule_id} ({f.repo})")
            why_part = f" | Why: {f.why}" if f.why else ""
            doc_part = f" | Docs ({f.doc_title}): {f.doc_url}" if f.doc_url else ""
            msg = _escape_gh_cmd(f"{f.message}{why_part} | Fix: {f.remediation}{doc_part}")
            lines.append(f"::{level} file={file_prop},line={f.line},col={f.col},title={title_prop}::{msg}")
    lines.append(
        f"HACS Conformance ({suite.profile.value}): "
        f"{'PASS' if suite.passed else 'FAIL'} — {suite.total_errors} error(s), {suite.total_warnings} warning(s)."
    )
    return "\n".join(lines) + "\n"


def format_json(suite: SuiteReport) -> str:
    """Render suite report as formatted JSON."""
    return json.dumps(suite.to_dict(), indent=2) + "\n"


def format_markdown(suite: SuiteReport) -> str:
    """Render suite report as GitHub Flavored Markdown with collapsible developer guides."""
    if suite.passed and suite.total_warnings:
        overall = "⚠️ PASS (with warnings)"
    elif suite.passed:
        overall = "✅ PASS"
    else:
        overall = "❌ FAIL"
    lines: list[str] = [
        f"# HACS Conformance Report (`profile={suite.profile.value}`)",
        "",
        f"**Overall Status:** {overall} — **{suite.total_errors}** error(s), **{suite.total_warnings}** warning(s) (**{suite.total_findings}** total) across **{len(suite.repos)}** repository/repositories.",
        "",
        "## Summary by Repository",
        "",
        "| Repository | Category | Status | Errors | Warnings | Universal (`hacs`) | Uniformity (`strict`) | Breakdown |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for repo in suite.repos:
        if repo.passed and repo.warnings:
            status = "⚠️ PASS"
        elif repo.passed:
            status = "✅ PASS"
        else:
            status = "❌ FAIL"
        counts = Counter(f.group for f in repo.findings)
        breakdown = ", ".join(f"`{k}`: {v}" for k, v in sorted(counts.items())) or "—"
        lines.append(
            f"| `{repo.repo_name}` | `{repo.category.value}` | {status} | "
            f"{len(repo.errors)} | {len(repo.warnings)} | {len(repo.hacs_findings)} | {len(repo.org_findings)} | {breakdown} |"
        )

    all_counts = Counter(f.group for r in suite.repos for f in r.findings)
    if all_counts:
        lines.extend(
            [
                "",
                "## Summary by Rule Group",
                "",
                "| Group | Area | Findings |",
                "| :--- | :--- | :---: |",
            ]
        )
        for grp, cnt in sorted(all_counts.items()):
            lines.append(f"| `{grp}` | {GROUP_LABELS.get(grp, grp)} | {cnt} |")

    for repo in suite.repos:
        lines.extend(["", f"## `{repo.repo_name}` (`{repo.category.value}` — {len(repo.findings)} finding(s))", ""])
        if repo.detection_reason or repo.capabilities:
            caps = ", ".join(f"`{c}`" for c in repo.capabilities) or "none"
            active = ", ".join(f"`{s}`" for s in repo.active_suites) or "none"
            skipped = ", ".join(f"`{s}`" for s in repo.skipped_suites) or "none"
            lines.extend(
                [
                    f"> **Detected Category:** `{repo.category.value}` ({repo.detection_reason or 'explicit'})  ",
                    f"> **Capabilities:** {caps}  ",
                    f"> **Active Rule Paths:** {active} | **Skipped:** {skipped}",
                    "",
                ]
            )
        if not repo.findings:
            lines.append("✅ Zero conformance findings.")
            continue

        grouped: dict[str, list[Finding]] = {}
        for f in sorted(repo.findings, key=lambda x: (x.group, x.rule_id, x.file, x.line)):
            grouped.setdefault(f.group, []).append(f)

        for grp, items in sorted(grouped.items()):
            lines.append(f"### `{grp}` — {GROUP_LABELS.get(grp, grp)} ({len(items)})")
            lines.append("")
            lines.append("| Rule | Severity | Location | Issue | How to Fix & Docs |")
            lines.append("| :--- | :---: | :--- | :--- | :--- |")
            for item in items:
                sev = "⚠️ Warning" if item.severity == Severity.WARNING else "❌ Error"
                loc = f"`{item.file}:{item.line}`"
                msg = item.message.replace("|", "\\|").replace("\n", " ")
                rem = item.remediation.replace("|", "\\|").replace("\n", " ")
                dtitle = item.doc_title or "Documentation"
                ref = f" ([{dtitle}]({item.doc_url}))" if item.doc_url else ""
                lines.append(f"| `{item.rule_id}` | {sev} | {loc} | {msg} | {rem}{ref} |")
            lines.append("")

            # Collapsible Developer Guide per unique triggered rule ID
            by_rule: dict[str, list[Finding]] = {}
            for item in items:
                by_rule.setdefault(item.rule_id, []).append(item)

            lines.append("<details>")
            lines.append(f"<summary>Detailed Developer Guide — {grp} (Why It Fails, Code Context & Fix Examples)</summary>")
            lines.append("")
            for rid, ritems in sorted(by_rule.items()):
                sample = ritems[0]
                lines.append(f"#### `{rid}` ({len(ritems)} occurrence{'s' if len(ritems) != 1 else ''})")
                if sample.why:
                    lines.append(f"- **Why It Fails:** {sample.why}")
                if sample.doc_url:
                    lines.append(f"- **Documentation:** [{sample.doc_title or 'Docs'}]({sample.doc_url})")
                snippets = [it for it in ritems if it.snippet][:5]
                if snippets:
                    lines.append("- **Example Offending Lines:**")
                    for sp in snippets:
                        safe_sp = sp.snippet.replace("`", "'")
                        lines.append(f"  - `{sp.file}:{sp.line}` → `{safe_sp}`")
                if sample.fix_example:
                    lang = "javascript" if grp == "FE" else ("yaml" if grp == "WF" else ("json" if grp in ("META", "BRAND", "TRANS") else "python"))
                    lines.append("- **Fix Example:**")
                    lines.append(f"  ```{lang}")
                    for ex_line in sample.fix_example.splitlines():
                        lines.append(f"  {ex_line}")
                    lines.append("  ```")
                lines.append("")
            lines.append("</details>")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
