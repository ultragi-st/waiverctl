"""Deterministic SOC 2 / ISO 27001 / DORA audit register & Type II continuity exporter."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from waiverctl.models import (
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    Severity,
)

AUDIT_SCHEMA_VERSION = "1.0.0"

_SOC2_RE = re.compile(r"^(?:SOC\s*2[-_:\s]*)?(?:CC|A|C|PI|P)\d+(?:\.\d+)*$", re.IGNORECASE)
_ISO27001_RE = re.compile(
    r"^(?:ISO[-_:\s]*27001(?:[:\-_\s]*\d{4})?[-_:\s]*)?A\.\d+(?:\.\d+)*$", re.IGNORECASE
)
_DORA_RE = re.compile(r"^DORA[-_:\s]*(?:Art\.?\s*)?\d+", re.IGNORECASE)
_NIST_RE = re.compile(r"^(?:NIST[-_:\s]*800-53[-_:\s]*)?[A-Z]{2}-\d+(?:\(\d+\))?$", re.IGNORECASE)
_PCIDSS_RE = re.compile(r"^PCI[-_:\s]*DSS[-_:\s]*\d+(?:\.\d+)*$", re.IGNORECASE)
_CIS_RE = re.compile(r"^CIS[-_:\s]*(?:v\d+(?:\.\d+)?[-_:\s]*)?\d+(?:\.\d+)*$", re.IGNORECASE)

_FRAMEWORK_ORDER = ("soc2", "iso27001", "dora", "nist_800_53", "pci_dss", "cis", "other")
_DEGRADED_STATUSES = frozenset(
    {
        ExceptionStatus.EXPIRED.value,
        ExceptionStatus.INVALID_SOD.value,
        ExceptionStatus.SCOPE_CREEP.value,
        ExceptionStatus.POLICY_VIOLATION.value,
    }
)


def _classify_control(control_id: str) -> str:
    """Classify a control identifier into its primary compliance framework."""
    ctrl = control_id.strip()
    upper = ctrl.upper()
    if upper.startswith("DORA") or _DORA_RE.match(ctrl):
        return "dora"
    if upper.startswith("ISO") or _ISO27001_RE.match(ctrl):
        return "iso27001"
    if upper.startswith("PCI") or _PCIDSS_RE.match(ctrl):
        return "pci_dss"
    if upper.startswith("CIS") or _CIS_RE.match(ctrl):
        return "cis"
    if upper.startswith("SOC2") or upper.startswith("SOC 2") or _SOC2_RE.match(ctrl):
        return "soc2"
    if upper.startswith("NIST") or _NIST_RE.match(ctrl):
        return "nist_800_53"
    return "other"


def _normalize_control_id(control_id: str, framework: str) -> str:
    """Normalize equivalent control ID spellings to a canonical form per framework."""
    ctrl = control_id.strip()
    if framework == "soc2":
        stripped = re.sub(r"^SOC\s*2[-_:\s]*", "", ctrl, flags=re.IGNORECASE)
        return stripped.upper()
    if framework == "iso27001":
        stripped = re.sub(
            r"^ISO[-_:\s]*27001(?:[:\-_\s]*\d{4})?[-_:\s]*", "", ctrl, flags=re.IGNORECASE
        )
        return stripped.upper()
    if framework == "dora":
        stripped = re.sub(r"^DORA[-_:\s]*(?:ART\.?[-_:\s]*)?", "", ctrl, flags=re.IGNORECASE)
        return f"DORA-Art-{stripped}"
    if framework == "nist_800_53":
        stripped = re.sub(r"^NIST[-_:\s]*800-53[-_:\s]*", "", ctrl, flags=re.IGNORECASE)
        return stripped.upper()
    if framework == "pci_dss":
        stripped = re.sub(r"^PCI[-_:\s]*DSS[-_:\s]*", "", ctrl, flags=re.IGNORECASE)
        return f"PCI-DSS-{stripped}"
    if framework == "cis":
        stripped = re.sub(r"^CIS[-_:\s]*", "", ctrl, flags=re.IGNORECASE)
        return f"CIS-{stripped}"
    return ctrl


def _build_framework_registers(
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    evaluations: Sequence[ExceptionEvaluation],
    unwaived_finding_ids: set[str],
) -> dict[str, dict[str, Any]]:
    """Aggregate findings and exceptions into compliance framework registers."""
    exceptions_by_id: dict[str, list[ExceptionEntry]] = {}
    for exc in exceptions:
        exceptions_by_id.setdefault(exc.id, []).append(exc)

    evals_by_id: dict[str, list[ExceptionEvaluation]] = {}
    for ev in evaluations:
        evals_by_id.setdefault(ev.exception_id, []).append(ev)

    # Fail closed on duplicate exception_id conflicts: an exception_id can only
    # suppress findings if ALL of its evaluations are valid for suppression.
    invalid_exception_ids: set[str] = {
        exc_id
        for exc_id, ev_list in evals_by_id.items()
        if any(ev.status.value in _DEGRADED_STATUSES for ev in ev_list)
    }
    valid_waivers_by_finding: dict[str, list[str]] = {}
    for exc_id, ev_list in sorted(evals_by_id.items()):
        if exc_id in invalid_exception_ids:
            continue
        if all(ev.status.is_valid_for_suppression for ev in ev_list):
            for ev in ev_list:
                for fid in ev.matched_finding_ids:
                    if fid not in unwaived_finding_ids:
                        valid_waivers_by_finding.setdefault(fid, []).append(exc_id)

    # framework -> canonical_control_id -> sets of findings/suppressed/exceptions/invalid_exceptions
    buckets: dict[str, dict[str, dict[str, set[str]]]] = {fw: {} for fw in _FRAMEWORK_ORDER}

    def _get_entry(fw: str, norm_ctrl: str) -> dict[str, set[str]]:
        return buckets[fw].setdefault(
            norm_ctrl,
            {
                "findings": set(),
                "suppressed": set(),
                "exceptions": set(),
                "invalid_exceptions": set(),
            },
        )

    for finding in sorted(findings, key=lambda f: f.finding_id):
        waiver_ids = valid_waivers_by_finding.get(finding.finding_id, [])
        is_suppressed = bool(waiver_ids) and finding.finding_id not in unwaived_finding_ids
        raw_controls = set(finding.controls)
        for wid in waiver_ids:
            for exc in exceptions_by_id.get(wid, ()):
                raw_controls.update(exc.controls)

        seen_pairs: set[tuple[str, str]] = set()
        for ctrl in sorted(raw_controls):
            fw = _classify_control(ctrl)
            norm_ctrl = _normalize_control_id(ctrl, fw)
            pair = (fw, norm_ctrl)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            entry = _get_entry(fw, norm_ctrl)
            entry["findings"].add(finding.finding_id)
            if is_suppressed:
                entry["suppressed"].add(finding.finding_id)
                entry["exceptions"].update(waiver_ids)

    # Register controls declared on exceptions even if orphaned/unmatched.
    for exc_id, exc_list in sorted(exceptions_by_id.items()):
        is_invalid_exc = exc_id in invalid_exception_ids
        for exc in exc_list:
            for ctrl in sorted(exc.controls):
                fw = _classify_control(ctrl)
                norm_ctrl = _normalize_control_id(ctrl, fw)
                entry = _get_entry(fw, norm_ctrl)
                entry["exceptions"].add(exc_id)
                if is_invalid_exc:
                    entry["invalid_exceptions"].add(exc_id)

    registers: dict[str, dict[str, Any]] = {}
    for fw in _FRAMEWORK_ORDER:
        control_records: list[dict[str, Any]] = []
        total_findings = 0
        total_suppressed = 0
        for ctrl_id in sorted(buckets[fw]):
            data = buckets[fw][ctrl_id]
            f_ids = sorted(data["findings"])
            s_ids = sorted(data["suppressed"])
            e_ids = sorted(data["exceptions"])
            inv_e_ids = sorted(data["invalid_exceptions"])
            unwaived_count = len(f_ids) - len(s_ids)
            total_findings += len(f_ids)
            total_suppressed += len(s_ids)

            if unwaived_count > 0 or inv_e_ids:
                status = "non_compliant"
            elif s_ids:
                status = "waived"
            else:
                status = "compliant"

            control_records.append(
                {
                    "control_id": ctrl_id,
                    "status": status,
                    "finding_ids": f_ids,
                    "suppressed_finding_ids": s_ids,
                    "exception_ids": e_ids,
                }
            )

        registers[fw] = {
            "control_count": len(control_records),
            "finding_count": total_findings,
            "suppressed_count": total_suppressed,
            "unwaived_count": total_findings - total_suppressed,
            "controls": control_records,
        }

    return registers


def _worst_status_by_exception_id(
    evaluations: Sequence[ExceptionEvaluation],
) -> dict[str, str]:
    """Map exception_id -> worst (fail-closed) status when duplicates exist."""
    priority = {
        ExceptionStatus.POLICY_VIOLATION.value: 6,
        ExceptionStatus.INVALID_SOD.value: 5,
        ExceptionStatus.SCOPE_CREEP.value: 4,
        ExceptionStatus.EXPIRED.value: 3,
        ExceptionStatus.ORPHANED.value: 2,
        ExceptionStatus.EXPIRING_SOON.value: 1,
        ExceptionStatus.ACTIVE.value: 0,
    }
    result: dict[str, str] = {}
    for ev in evaluations:
        val = ev.status.value
        existing = result.get(ev.exception_id)
        if existing is None or priority.get(val, 0) > priority.get(existing, 0):
            result[ev.exception_id] = val
    return result


def _build_continuity_diff(
    previous_report: GateReport,
    current_report: GateReport,
) -> dict[str, Any]:
    """Compute a deterministic Type II audit continuity window diff between two gate reports.

    Raises ``ValueError`` if ``current_report.evaluated_at < previous_report.evaluated_at``
    to prevent replay/swapped-window attacks from masking expirations or regressions.
    """
    if current_report.evaluated_at < previous_report.evaluated_at:
        raise ValueError(
            "Inverted continuity window: current_report.evaluated_at "
            f"({current_report.evaluated_at.isoformat()}) precedes previous_report.evaluated_at "
            f"({previous_report.evaluated_at.isoformat()})"
        )

    prev_unwaived = {f.finding_id for f in previous_report.unwaived_findings}
    curr_unwaived = {f.finding_id for f in current_report.unwaived_findings}

    prev_sev_by_id: dict[str, Severity] = {}
    for f in previous_report.unwaived_findings:
        existing_sev = prev_sev_by_id.get(f.finding_id)
        if existing_sev is None or f.severity.rank > existing_sev.rank:
            prev_sev_by_id[f.finding_id] = f.severity

    curr_sev_by_id: dict[str, Severity] = {}
    for f in current_report.unwaived_findings:
        existing_sev = curr_sev_by_id.get(f.finding_id)
        if existing_sev is None or f.severity.rank > existing_sev.rank:
            curr_sev_by_id[f.finding_id] = f.severity

    severity_escalations: list[dict[str, str]] = []
    for fid in sorted(prev_unwaived & curr_unwaived):
        p_sev = prev_sev_by_id[fid]
        c_sev = curr_sev_by_id[fid]
        if c_sev.rank > p_sev.rank:
            severity_escalations.append(
                {
                    "finding_id": fid,
                    "previous_severity": p_sev.value,
                    "current_severity": c_sev.value,
                }
            )

    prev_evals = _worst_status_by_exception_id(previous_report.evaluations)
    curr_evals = _worst_status_by_exception_id(current_report.evaluations)

    all_exc_ids = sorted(set(prev_evals) | set(curr_evals))
    transitions: list[dict[str, str | None]] = []
    newly_expired: list[str] = []
    degraded_exceptions: list[str] = []
    newly_added: list[str] = []
    removed: list[str] = []

    for exc_id in all_exc_ids:
        prev_status = prev_evals.get(exc_id)
        curr_status = curr_evals.get(exc_id)
        if prev_status is None and curr_status is not None:
            newly_added.append(exc_id)
            transitions.append(
                {
                    "exception_id": exc_id,
                    "previous_status": None,
                    "current_status": curr_status,
                }
            )
            if curr_status == ExceptionStatus.EXPIRED.value:
                newly_expired.append(exc_id)
            if curr_status in _DEGRADED_STATUSES:
                degraded_exceptions.append(exc_id)
        elif prev_status is not None and curr_status is None:
            removed.append(exc_id)
            transitions.append(
                {
                    "exception_id": exc_id,
                    "previous_status": prev_status,
                    "current_status": None,
                }
            )
        elif prev_status != curr_status:
            transitions.append(
                {
                    "exception_id": exc_id,
                    "previous_status": prev_status,
                    "current_status": curr_status,
                }
            )
            if curr_status == ExceptionStatus.EXPIRED.value:
                newly_expired.append(exc_id)
            if curr_status in _DEGRADED_STATUSES:
                degraded_exceptions.append(exc_id)

    duration_hours = round(
        (current_report.evaluated_at - previous_report.evaluated_at).total_seconds() / 3600.0,
        2,
    )
    prev_label = "PASS" if previous_report.passed else "FAIL"
    curr_label = "PASS" if current_report.passed else "FAIL"
    newly_introduced_unwaived = sorted(curr_unwaived - prev_unwaived)

    return {
        "window_start": previous_report.evaluated_at.isoformat(),
        "window_end": current_report.evaluated_at.isoformat(),
        "duration_hours": duration_hours,
        "gate_status_transition": f"{prev_label} -> {curr_label}",
        "findings_delta": current_report.total_findings - previous_report.total_findings,
        "suppressed_delta": (
            current_report.suppressed_findings - previous_report.suppressed_findings
        ),
        "unwaived_delta": (
            len(current_report.unwaived_findings) - len(previous_report.unwaived_findings)
        ),
        "newly_introduced_unwaived": newly_introduced_unwaived,
        "remediated_or_waived": sorted(prev_unwaived - curr_unwaived),
        "persistent_unwaived": sorted(prev_unwaived & curr_unwaived),
        "severity_escalations": severity_escalations,
        "newly_added_exceptions": newly_added,
        "removed_exceptions": removed,
        "newly_expired_exceptions": newly_expired,
        "degraded_exceptions": degraded_exceptions,
        "exception_status_transitions": transitions,
        "continuous_compliance": (
            previous_report.passed
            and current_report.passed
            and not newly_expired
            and not degraded_exceptions
            and not newly_introduced_unwaived
            and not severity_escalations
        ),
    }


def _build_exception_register_entry(
    exc_id: str,
    exc: ExceptionEntry | None,
    ev: ExceptionEvaluation | None,
) -> dict[str, Any]:
    """Construct a single audit register row for an exception/evaluation pair."""
    scope: dict[str, str] = {}
    if exc is not None:
        if exc.fingerprint is not None:
            scope["fingerprint"] = exc.fingerprint
        if exc.file_path is not None:
            scope["file_path"] = exc.file_path
        if exc.resource_id is not None:
            scope["resource_id"] = exc.resource_id
        if exc.path_glob is not None:
            scope["path_glob"] = exc.path_glob

    return {
        "exception_id": exc_id,
        "status": ev.status.value if ev is not None else "unevaluated",
        "is_valid_for_suppression": (
            ev.status.is_valid_for_suppression if ev is not None else False
        ),
        "rule_id": exc.rule_id if exc is not None else None,
        "tool": exc.tool if exc is not None else None,
        "scope": scope,
        "requester": exc.requester if exc is not None else None,
        "approver": exc.approver if exc is not None else None,
        "sod_verified": ev.sod_verified if ev is not None else False,
        "signature_verified": ev.signature_verified if ev is not None else False,
        "created_at": exc.created_at.isoformat() if exc is not None else None,
        "expires_at": exc.expires_at.isoformat() if exc is not None else None,
        "effective_expires_at": (
            exc.effective_expires_at.isoformat() if exc is not None else None
        ),
        "days_remaining": ev.days_remaining if ev is not None else None,
        "renewal_count": exc.renewal_count if exc is not None else 0,
        "max_matches": exc.max_matches if exc is not None else None,
        "matched_finding_count": ev.match_count if ev is not None else 0,
        "matched_finding_ids": list(ev.matched_finding_ids) if ev is not None else [],
        "ticket": exc.ticket if exc is not None else "",
        "compensating_control": exc.compensating_control if exc is not None else "",
        "justification": exc.justification if exc is not None else "",
        "controls": list(exc.controls) if exc is not None else [],
        "reasons": list(ev.reasons) if ev is not None else [],
    }


def build_audit_json(
    report: GateReport,
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    *,
    previous_report: GateReport | None = None,
) -> dict[str, Any]:
    """Build a deterministic SOC 2 / ISO 27001 / DORA audit register JSON payload."""
    exceptions_by_id: dict[str, list[ExceptionEntry]] = {}
    for exc in exceptions:
        exceptions_by_id.setdefault(exc.id, []).append(exc)

    evals_by_id: dict[str, list[ExceptionEvaluation]] = {}
    for ev in report.evaluations:
        evals_by_id.setdefault(ev.exception_id, []).append(ev)

    status_counts: dict[ExceptionStatus, int] = {st: 0 for st in ExceptionStatus}
    for item_eval in report.evaluations:
        status_counts[item_eval.status] += 1

    unwaived_by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}
    for unwaived_f in report.unwaived_findings:
        unwaived_by_severity[unwaived_f.severity.value] += 1

    exception_register: list[dict[str, Any]] = []
    for exc_id in sorted(set(exceptions_by_id) | set(evals_by_id)):
        exc_list = exceptions_by_id.get(exc_id, [])
        ev_list = evals_by_id.get(exc_id, [])
        row_count = max(len(exc_list), len(ev_list))
        for idx in range(row_count):
            exc_entry: ExceptionEntry | None = (
                exc_list[idx] if idx < len(exc_list) else (exc_list[-1] if exc_list else None)
            )
            ev_entry: ExceptionEvaluation | None = ev_list[idx] if idx < len(ev_list) else None
            exception_register.append(_build_exception_register_entry(exc_id, exc_entry, ev_entry))

    unwaived_list = [
        {
            "finding_id": f.finding_id,
            "tool": f.tool,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "message": f.message,
            "fingerprint": f.fingerprint,
            "file_path": f.file_path,
            "start_line": f.start_line,
            "resource_id": f.resource_id,
            "controls": list(f.controls),
        }
        for f in sorted(report.unwaived_findings, key=lambda x: x.finding_id)
    ]

    mutations_list = [
        {
            "exception_id": m.exception_id,
            "kind": m.kind.value,
            "is_risk_increasing": m.is_risk_increasing,
            "field": m.field,
            "before": m.before,
            "after": m.after,
            "summary": m.summary,
        }
        for m in report.mutations
    ]

    continuity = (
        _build_continuity_diff(previous_report, report) if previous_report is not None else None
    )

    unwaived_finding_ids = {f.finding_id for f in report.unwaived_findings}

    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "evaluated_at": report.evaluated_at.isoformat(),
        "gate_summary": {
            "passed": report.passed,
            "total_findings": report.total_findings,
            "suppressed_findings": report.suppressed_findings,
            "unwaived_findings": len(report.unwaived_findings),
            "unwaived_by_severity": unwaived_by_severity,
            "unwaived_critical": unwaived_by_severity[Severity.CRITICAL.value],
            "unwaived_high": unwaived_by_severity[Severity.HIGH.value],
            "active_exceptions": status_counts[ExceptionStatus.ACTIVE],
            "expiring_soon_exceptions": status_counts[ExceptionStatus.EXPIRING_SOON],
            "expired_exceptions": status_counts[ExceptionStatus.EXPIRED],
            "orphaned_exceptions": status_counts[ExceptionStatus.ORPHANED],
            "invalid_or_violating_exceptions": (
                status_counts[ExceptionStatus.INVALID_SOD]
                + status_counts[ExceptionStatus.SCOPE_CREEP]
                + status_counts[ExceptionStatus.POLICY_VIOLATION]
            ),
            "policy_violations": list(report.policy_violations),
            "warnings": list(report.warnings),
        },
        "framework_registers": _build_framework_registers(
            findings, exceptions, report.evaluations, unwaived_finding_ids
        ),
        "exception_register": exception_register,
        "unwaived_findings": unwaived_list,
        "mutations": mutations_list,
        "continuity_window": continuity,
    }


def _escape_md(value: object) -> str:
    """Escape Markdown table, inline-code, HTML, and line-break characters safely."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("\\", "\\\\")
    text = text.replace("|", "\\|")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "&#96;")
    return text


def _escape_md_inline(value: object) -> str:
    """Sanitize inline list/paragraph values against newline and HTML injection."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text


def render_audit_markdown(
    report: GateReport,
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    *,
    previous_report: GateReport | None = None,
) -> str:
    """Render a deterministic auditor-ready SOC 2 / ISO 27001 / DORA Markdown report."""
    payload = build_audit_json(report, findings, exceptions, previous_report=previous_report)
    summary = payload["gate_summary"]
    gate_badge = "PASS" if summary["passed"] else "FAIL"

    lines: list[str] = [
        "# Waiverctl Governance & Risk-Acceptance Audit Register",
        "",
        f"- **Evaluated At (UTC):** `{_escape_md(payload['evaluated_at'])}`",
        f"- **Policy Gate Decision:** **{gate_badge}**",
        f"- **Total Findings:** {summary['total_findings']} "
        f"(Suppressed: {summary['suppressed_findings']}, "
        f"Unwaived: {summary['unwaived_findings']}, "
        f"Critical: {summary['unwaived_critical']}, "
        f"High: {summary['unwaived_high']})",
        f"- **Exceptions:** Active={summary['active_exceptions']}, "
        f"Expiring Soon={summary['expiring_soon_exceptions']}, "
        f"Expired={summary['expired_exceptions']}, "
        f"Orphaned={summary['orphaned_exceptions']}, "
        f"Invalid/Violating={summary['invalid_or_violating_exceptions']}",
        "",
        "## Compliance Framework Registers "
        "(SOC 2 / ISO 27001 / DORA / NIST 800-53 / PCI-DSS / CIS)",
        "",
        "| Framework | Controls | Findings | Suppressed | Unwaived |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    fw_labels = {
        "soc2": "SOC 2",
        "iso27001": "ISO 27001:2022",
        "dora": "DORA",
        "nist_800_53": "NIST 800-53",
        "pci_dss": "PCI-DSS",
        "cis": "CIS",
        "other": "Other",
    }
    for fw_key, fw_title in fw_labels.items():
        fw = payload["framework_registers"][fw_key]
        lines.append(
            f"| {fw_title} | {fw['control_count']} | {fw['finding_count']} | "
            f"{fw['suppressed_count']} | {fw['unwaived_count']} |"
        )

    lines.extend(["", "## Exception & Risk-Acceptance Register", ""])
    if payload["exception_register"]:
        lines.extend(
            [
                "| Exception ID | Status | Rule | Requester | Approver | SoD | "
                "Expires (UTC) | Ticket | Matches |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | ---: |",
            ]
        )
        for exc in payload["exception_register"]:
            lines.append(
                f"| `{_escape_md(exc['exception_id'])}` "
                f"| `{_escape_md(exc['status'])}` "
                f"| `{_escape_md(exc['rule_id'] or '-')}` "
                f"| {_escape_md(exc['requester'] or '-')} "
                f"| {_escape_md(exc['approver'] or '-')} "
                f"| {'yes' if exc['sod_verified'] else 'no'} "
                f"| `{_escape_md(exc['effective_expires_at'] or '-')}` "
                f"| {_escape_md(exc['ticket'] or '-')} "
                f"| {exc['matched_finding_count']} |"
            )
    else:
        lines.append("_No exceptions registered._")

    lines.extend(["", "## Unwaived Findings", ""])
    if payload["unwaived_findings"]:
        lines.extend(
            [
                "| Finding ID | Severity | Tool | Rule | Target | Controls |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in payload["unwaived_findings"]:
            target = item["file_path"] or item["resource_id"] or "-"
            if item["file_path"] and item["start_line"]:
                target = f"{item['file_path']}:{item['start_line']}"
            ctrls = ", ".join(item["controls"]) if item["controls"] else "-"
            lines.append(
                f"| `{_escape_md(item['finding_id'])}` "
                f"| `{_escape_md(item['severity'])}` "
                f"| {_escape_md(item['tool'])} "
                f"| `{_escape_md(item['rule_id'])}` "
                f"| `{_escape_md(target)}` "
                f"| {_escape_md(ctrls)} |"
            )
    else:
        lines.append("_No unwaived findings._")

    if summary["policy_violations"]:
        lines.extend(["", "## Policy Violations", ""])
        for violation in summary["policy_violations"]:
            lines.append(f"- {_escape_md_inline(violation)}")

    if summary["warnings"]:
        lines.extend(["", "## Warnings", ""])
        for warning in summary["warnings"]:
            lines.append(f"- {_escape_md_inline(warning)}")

    continuity = payload["continuity_window"]
    if continuity is not None:
        newly_intro = ", ".join(
            _escape_md_inline(item) for item in continuity["newly_introduced_unwaived"]
        )
        remediated = ", ".join(
            _escape_md_inline(item) for item in continuity["remediated_or_waived"]
        )
        newly_exp = ", ".join(
            _escape_md_inline(item) for item in continuity["newly_expired_exceptions"]
        )
        lines.extend(
            [
                "",
                "## Type II Continuity Window Diff",
                "",
                f"- **Window:** `{_escape_md(continuity['window_start'])}` -> "
                f"`{_escape_md(continuity['window_end'])}` "
                f"({continuity['duration_hours']}h)",
                f"- **Gate Transition:** `{_escape_md(continuity['gate_status_transition'])}`",
                f"- **Continuous Compliance:** "
                f"{'YES' if continuity['continuous_compliance'] else 'NO'}",
                f"- **Deltas:** findings={continuity['findings_delta']:+d}, "
                f"suppressed={continuity['suppressed_delta']:+d}, "
                f"unwaived={continuity['unwaived_delta']:+d}",
                f"- **Newly Introduced Unwaived:** {newly_intro or 'none'}",
                f"- **Remediated or Waived:** {remediated or 'none'}",
                f"- **Newly Expired Exceptions:** {newly_exp or 'none'}",
            ]
        )

    lines.append("")
    return "\n".join(lines)
