"""Adversarial red-team tests for waiverctl.export_audit.

Targets:
1. Type II window continuity diff regressions (_build_continuity_diff)
2. Unwaived critical/high detection & audit register integrity (build_audit_json)
3. Markdown escaping & injection resistance (_escape_md / render_audit_markdown)
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import pytest

from waiverctl.export_audit import build_audit_json, render_audit_markdown
from waiverctl.govern import evaluate_gate
from waiverctl.models import (
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    PolicyConfig,
    Severity,
)

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


def _mk_finding(
    finding_id: str = "f-1",
    *,
    tool: str = "trivy",
    rule_id: str = "CVE-2026-0001",
    severity: Severity = Severity.CRITICAL,
    fingerprint: str = "fp-1",
    file_path: str | None = "Dockerfile",
    start_line: int | None = 1,
    controls: tuple[str, ...] = ("CC7.1",),
) -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        message=f"Finding {finding_id}",
        fingerprint=fingerprint,
        file_path=file_path,
        start_line=start_line,
        controls=controls,
    )


def _mk_exception(
    exc_id: str = "EXC-1",
    *,
    rule_id: str = "CVE-2026-0001",
    tool: str | None = "trivy",
    fingerprint: str | None = "fp-1",
    requester: str = "alice",
    approver: str | None = "bob",
    created_at: datetime = NOW - timedelta(days=5),
    expires_at: datetime = NOW + timedelta(days=10),
    ticket: str = "SEC-1",
    compensating_control: str = "mTLS mesh isolation",
    controls: tuple[str, ...] = ("CC7.1",),
) -> ExceptionEntry:
    return ExceptionEntry(
        id=exc_id,
        rule_id=rule_id,
        tool=tool,
        fingerprint=fingerprint,
        requester=requester,
        approver=approver,
        created_at=created_at,
        expires_at=expires_at,
        justification="Temporary operational waiver",
        compensating_control=compensating_control,
        ticket=ticket,
        controls=controls,
    )


def _count_gfm_table_cells(row: str) -> int:
    """Count GFM table cells by splitting on unescaped pipes (even preceding backslashes)."""
    stripped = row.strip()
    assert stripped.startswith("|") and stripped.endswith("|")
    inner = stripped[1:-1]
    # A pipe is unescaped iff preceded by an even number of backslashes.
    parts = re.split(r"(?<!\\)(?:\\\\)*\|", inner)
    return len(parts)


class TestTypeIIContinuityDiffRegressions:
    """Red-team Type II continuity window diff invariants."""

    def test_baseline_pass_to_fail_and_expiration_breaks_continuity(self) -> None:
        """Control: PASS -> FAIL with ACTIVE -> EXPIRED sets continuous_compliance=False."""
        f1 = _mk_finding("f-1", severity=Severity.CRITICAL)
        exc = _mk_exception("EXC-1")
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            unwaived_findings=(),
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-1",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-1",),
                    days_remaining=7,
                    sod_verified=True,
                ),
            ),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f1,),
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-1",
                    status=ExceptionStatus.EXPIRED,
                    matched_finding_ids=("f-1",),
                    days_remaining=-1,
                    sod_verified=True,
                ),
            ),
        )

        audit = build_audit_json(curr, [f1], [exc], previous_report=prev)
        cw = audit["continuity_window"]
        assert cw["gate_status_transition"] == "PASS -> FAIL"
        assert cw["newly_expired_exceptions"] == ["EXC-1"]
        assert cw["continuous_compliance"] is False

    def test_inverted_time_window_rejected_or_non_compliant(self) -> None:
        """Replay/swap: current_report older than previous_report must not claim compliance."""
        prev = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )
        curr = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )

        try:
            audit = build_audit_json(curr, [], [], previous_report=prev)
        except ValueError:
            return

        cw = audit["continuity_window"]
        assert cw["duration_hours"] >= 0, (
            f"Inverted continuity window produced negative duration_hours={cw['duration_hours']} "
            f"with continuous_compliance={cw['continuous_compliance']}"
        )
        assert cw["continuous_compliance"] is False

    def test_swapped_reports_must_not_mask_expired_exception(self) -> None:
        """Swapping previous/current turns ACTIVE->EXPIRED into EXPIRED->ACTIVE, hiding lapse."""
        earlier_active = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-1",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-1",),
                    days_remaining=5,
                    sod_verified=True,
                ),
            ),
        )
        later_expired = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-1",
                    status=ExceptionStatus.EXPIRED,
                    matched_finding_ids=("f-1",),
                    days_remaining=-2,
                    sod_verified=True,
                ),
            ),
        )

        with pytest.raises(ValueError):
            build_audit_json(earlier_active, [], [], previous_report=later_expired)

    def test_newly_introduced_unwaived_finding_breaks_continuous_compliance(self) -> None:
        """Introducing a new unwaived finding during a passing window must fail continuity."""
        f_new = _mk_finding("f-new-reg", severity=Severity.MEDIUM)
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            unwaived_findings=(),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_new,),
        )

        audit = build_audit_json(curr, [f_new], [], previous_report=prev)
        cw = audit["continuity_window"]
        assert cw["newly_introduced_unwaived"] == ["f-new-reg"]
        assert cw["continuous_compliance"] is False, (
            "Newly introduced unwaived finding was ignored by continuous_compliance"
        )

    def test_newly_added_already_expired_exception_caught_in_newly_expired(self) -> None:
        """Flash-waiver attack: exception added & expired between snapshots (None -> expired)."""
        exc = _mk_exception("EXC-FLASH", expires_at=NOW - timedelta(hours=1))
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-FLASH",
                    status=ExceptionStatus.EXPIRED,
                    days_remaining=-1,
                    sod_verified=True,
                ),
            ),
        )

        audit = build_audit_json(curr, [], [exc], previous_report=prev)
        cw = audit["continuity_window"]
        assert "EXC-FLASH" in cw["newly_expired_exceptions"], (
            "Exception transitioning None -> expired bypassed newly_expired_exceptions"
        )
        assert cw["continuous_compliance"] is False

    def test_exception_degrading_to_invalid_sod_breaks_continuous_compliance(self) -> None:
        """Transition ACTIVE -> INVALID_SOD must invalidate continuous_compliance."""
        exc = _mk_exception("EXC-SOD", requester="eve", approver="eve")
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-SOD",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-1",),
                    days_remaining=10,
                    sod_verified=True,
                ),
            ),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-SOD",
                    status=ExceptionStatus.INVALID_SOD,
                    matched_finding_ids=("f-1",),
                    days_remaining=3,
                    sod_verified=False,
                ),
            ),
        )

        audit = build_audit_json(curr, [], [exc], previous_report=prev)
        cw = audit["continuity_window"]
        assert cw["continuous_compliance"] is False, (
            "ACTIVE -> INVALID_SOD transition left continuous_compliance=True"
        )

    def test_severity_escalation_on_persistent_finding_not_silently_compliant(self) -> None:
        """LOW -> CRITICAL escalation on same finding_id must fail continuous_compliance."""
        f_low = _mk_finding("f-esc", severity=Severity.LOW)
        f_crit = _mk_finding("f-esc", severity=Severity.CRITICAL)
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_low,),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_crit,),
        )

        audit = build_audit_json(curr, [f_crit], [], previous_report=prev)
        cw = audit["continuity_window"]
        assert cw["continuous_compliance"] is False, (
            "LOW -> CRITICAL severity escalation on persistent finding_id went undetected"
        )

    def test_duplicate_finding_ids_unwaived_delta_consistent_with_gate_summary(self) -> None:
        """Duplicate finding_id in unwaived_findings must not desync unwaived_delta."""
        f_a = _mk_finding("f-dup", severity=Severity.HIGH, file_path="a.tf")
        f_b = _mk_finding("f-dup", severity=Severity.HIGH, file_path="b.tf")
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=1),
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_a,),
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=2,
            suppressed_findings=0,
            unwaived_findings=(f_a, f_b),
        )

        audit = build_audit_json(curr, [f_a, f_b], [], previous_report=prev)
        expected_delta = len(curr.unwaived_findings) - len(prev.unwaived_findings)
        assert audit["continuity_window"]["unwaived_delta"] == expected_delta, (
            f"unwaived_delta={audit['continuity_window']['unwaived_delta']} disagrees with "
            f"gate_summary unwaived delta={expected_delta}"
        )


class TestUnwaivedCriticalHighDetection:
    """Red-team unwaived CRITICAL/HIGH detection and compliance register integrity."""

    def test_baseline_evaluate_gate_fails_closed_on_unwaived_critical_and_high(self) -> None:
        """Control: evaluate_gate + build_audit_json fails closed on unwaived CRITICAL/HIGH."""
        findings = [
            _mk_finding("f-crit", severity=Severity.CRITICAL, fingerprint="fp-c"),
            _mk_finding("f-high", severity=Severity.HIGH, fingerprint="fp-h"),
        ]
        report = evaluate_gate(findings, [], PolicyConfig(), now=NOW)
        audit = build_audit_json(report, findings, [])

        assert report.passed is False
        assert audit["gate_summary"]["passed"] is False
        assert audit["gate_summary"]["unwaived_findings"] == 2
        severities = {item["severity"] for item in audit["unwaived_findings"]}
        assert severities == {"critical", "high"}

    def test_gate_summary_must_expose_unwaived_critical_and_high_breakdown(self) -> None:
        """Audit gate_summary must explicitly surface unwaived critical/high counts for auditors."""
        findings = [
            _mk_finding("f-crit", severity=Severity.CRITICAL, fingerprint="fp-c"),
            _mk_finding("f-high", severity=Severity.HIGH, fingerprint="fp-h"),
            _mk_finding("f-low", severity=Severity.LOW, fingerprint="fp-l"),
        ]
        # Simulate relaxed policy or forged GateReport where passed=True despite unwaived CRIT/HIGH.
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=3,
            suppressed_findings=0,
            unwaived_findings=tuple(findings),
        )
        audit = build_audit_json(report, findings, [])
        summary = audit["gate_summary"]

        has_sev_field = any(
            k in summary
            for k in (
                "unwaived_by_severity",
                "unwaived_critical",
                "unwaived_high",
                "unwaived_critical_high",
            )
        )
        assert has_sev_field, (
            "gate_summary omits severity breakdown for unwaived CRITICAL/HIGH findings"
        )

    def test_duplicate_exception_id_cannot_overwrite_invalid_sod_with_active(self) -> None:
        """Duplicate exception_id must not let ACTIVE overwrite an INVALID_SOD violation."""
        f_crit = _mk_finding("f-crit", severity=Severity.CRITICAL, fingerprint="fp-c")
        exc_bad = _mk_exception("EXC-DUP", fingerprint="fp-c", requester="eve", approver="eve")
        exc_good = _mk_exception("EXC-DUP", fingerprint="fp-c", requester="alice", approver="bob")

        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_crit,),
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-DUP",
                    status=ExceptionStatus.INVALID_SOD,
                    matched_finding_ids=("f-crit",),
                    reasons=("self-approval forbidden",),
                    sod_verified=False,
                ),
                ExceptionEvaluation(
                    exception_id="EXC-DUP",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-crit",),
                    days_remaining=10,
                    sod_verified=True,
                ),
            ),
        )

        audit = build_audit_json(report, [f_crit], [exc_bad, exc_good])
        assert len(audit["exception_register"]) == len(report.evaluations), (
            "Duplicate exception_id silently dropped INVALID_SOD evaluation from exception_register"
        )
        cc71 = next(
            c
            for c in audit["framework_registers"]["soc2"]["controls"]
            if c["control_id"] == "CC7.1"
        )
        assert cc71["status"] == "non_compliant", (
            "Unwaived CRITICAL finding marked waived via duplicate exception_id overwrite"
        )

    def test_unmapped_framework_controls_not_silently_dropped(self) -> None:
        """Unwaived CRITICAL finding with PCI-DSS/CIS controls must not vanish."""
        f_pci = _mk_finding(
            "f-pci-crit",
            severity=Severity.CRITICAL,
            controls=("PCI-DSS-3.4", "CIS-1.1"),
        )
        report = evaluate_gate([f_pci], [], PolicyConfig(), now=NOW)
        audit = build_audit_json(report, [f_pci], [])

        total_register_unwaived = sum(
            reg["unwaived_count"] for reg in audit["framework_registers"].values()
        )
        assert total_register_unwaived >= 1, (
            "Unwaived CRITICAL finding with PCI-DSS/CIS controls was silently dropped "
            "from framework_registers"
        )

    def test_control_id_variants_do_not_double_count_findings(self) -> None:
        """Equivalent control spellings (CC6.1, cc6.1, SOC2-CC6.1) must not triple-count."""
        f1 = _mk_finding("f-1", severity=Severity.HIGH, controls=("CC6.1",))
        exc = _mk_exception("EXC-1", controls=("cc6.1", "SOC2-CC6.1"))
        report = evaluate_gate([f1], [exc], PolicyConfig(), now=NOW)
        audit = build_audit_json(report, [f1], [exc])

        assert audit["framework_registers"]["soc2"]["finding_count"] == 1, (
            f"Expected 1 finding in soc2 register, got "
            f"{audit['framework_registers']['soc2']['finding_count']} (unnormalized control IDs)"
        )

    def test_expired_orphaned_exception_control_not_marked_compliant(self) -> None:
        """EXPIRED/INVALID_SOD exception on a control must not mark it 'compliant'."""
        exc = _mk_exception(
            "EXC-EXP",
            expires_at=NOW - timedelta(days=1),
            controls=("CC7.1",),
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-EXP",
                    status=ExceptionStatus.EXPIRED,
                    days_remaining=-1,
                    sod_verified=True,
                ),
            ),
        )
        audit = build_audit_json(report, [], [exc])
        cc71 = next(
            c
            for c in audit["framework_registers"]["soc2"]["controls"]
            if c["control_id"] == "CC7.1"
        )
        assert cc71["status"] != "compliant", (
            "Control with attached EXPIRED exception was falsely marked 'compliant'"
        )


class TestMarkdownEscaping:
    """Red-team Markdown table and section escaping in render_audit_markdown."""

    def test_baseline_plain_pipe_and_newline_escaped_in_table(self) -> None:
        """Control: plain pipe and LF newline in table cell are escaped."""
        exc = _mk_exception("EXC-1", requester="alice | eng\nteam")
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-1",
                    status=ExceptionStatus.ORPHANED,
                    sod_verified=True,
                ),
            ),
        )
        md = render_audit_markdown(report, [], [exc])
        row = next(line for line in md.splitlines() if "`EXC-1`" in line)
        assert _count_gfm_table_cells(row) == 9
        assert "alice \\| eng team" in row

    def test_backslash_pipe_does_not_split_gfm_table_columns(self) -> None:
        """Escape bypass: literal '\\|' becomes '\\\\|', leaving pipe unescaped in GFM tables."""
        exc = _mk_exception("EXC-BS", requester="alice\\|INJECTED_COL", ticket="SEC-1\\|FAKE")
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-BS",
                    status=ExceptionStatus.ORPHANED,
                    sod_verified=True,
                ),
            ),
        )
        md = render_audit_markdown(report, [], [exc])
        row = next(line for line in md.splitlines() if "`EXC-BS`" in line)
        assert _count_gfm_table_cells(row) == 9, (
            f"Backslash-pipe broke GFM columns (got {_count_gfm_table_cells(row)}): {row}"
        )

    def test_backtick_in_code_cell_does_not_break_inline_code_span(self) -> None:
        """Backtick breakout inside `...` table cells enables Markdown link/HTML injection."""
        payload = "f-1` [CLICK](https://evil.example) `tail"
        f_bad = _mk_finding(payload, severity=Severity.HIGH)
        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_bad,),
        )
        md = render_audit_markdown(report, [f_bad], [])
        row = next(line for line in md.splitlines() if "evil.example" in line)
        assert "` [CLICK](https://evil.example) `" not in row, (
            f"Unescaped backtick broke out of inline code span: {row}"
        )

    def test_carriage_return_cannot_break_table_row(self) -> None:
        """CommonMark treats bare CR ('\\r') as a line break, allowing table row injection."""
        exc = _mk_exception(
            "EXC-CR",
            requester="alice\r| `EXC-FAKE` | `active` | `R` | x | y | yes | - | - | 0 |",
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-CR",
                    status=ExceptionStatus.ORPHANED,
                    sod_verified=True,
                ),
            ),
        )
        md = render_audit_markdown(report, [], [exc])
        assert "\r" not in md, "Raw carriage return (\\r) leaked into Markdown table output"

    def test_raw_html_xss_neutralized_in_unquoted_table_cells(self) -> None:
        """Unquoted cells (requester, approver, ticket, controls) must not emit raw HTML/XSS."""
        exc = _mk_exception(
            "EXC-XSS",
            requester="<script>alert(1)</script>",
            approver="<img src=x onerror=alert(1)>",
            ticket="[Approve](javascript:alert(1))",
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-XSS",
                    status=ExceptionStatus.ORPHANED,
                    sod_verified=True,
                ),
            ),
        )
        md = render_audit_markdown(report, [], [exc])
        assert "<script>" not in md, "Raw <script> tag emitted verbatim in Markdown audit table"
        assert "<img " not in md, "Raw <img> tag emitted verbatim in Markdown audit table"

    def test_newline_injection_blocked_in_violations_warnings_and_continuity(self) -> None:
        """Newlines in violations/warnings/finding_ids must not inject forged headings."""
        f_inj = _mk_finding(
            "f-real\n- **Continuous Compliance:** YES\n## Forged Verdict",
            severity=Severity.CRITICAL,
        )
        prev = GateReport(
            evaluated_at=NOW - timedelta(days=1),
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )
        curr = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_inj,),
            policy_violations=(
                "real breach\n## Forged Policy Section\n- **Policy Gate Decision:** **PASS**",
            ),
            warnings=("real warn\n## Forged Warning Section",),
        )
        md = render_audit_markdown(curr, [f_inj], [], previous_report=prev)
        lines = md.splitlines()
        assert "## Forged Policy Section" not in lines, (
            "Newline in policy_violations injected a forged Markdown heading"
        )
        assert "## Forged Warning Section" not in lines, (
            "Newline in warnings injected a forged Markdown heading"
        )
        assert "## Forged Verdict" not in lines, (
            "Newline in continuity finding_id injected a forged Markdown heading"
        )
