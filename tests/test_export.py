"""Tests for waiverctl deterministic SARIF, OSCAL 1.1.2, and audit exporters."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import jsonschema  # type: ignore[import-untyped]
import pytest

from waiverctl.export_audit import build_audit_json, render_audit_markdown
from waiverctl.export_oscal import build_oscal_bundle, validate_oscal_bundle
from waiverctl.export_sarif import enrich_sarif
from waiverctl.models import (
    DiffMutation,
    DiffMutationKind,
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    RenewalEntry,
    Severity,
)

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


def _sample_findings() -> list[FindingIR]:
    return [
        FindingIR(
            finding_id="f-active",
            tool="checkov",
            rule_id="CKV_AWS_18",
            severity=Severity.HIGH,
            message="Ensure S3 bucket has access logging enabled",
            fingerprint="fp-active-001",
            file_path="infra/s3.tf",
            start_line=12,
            resource_id="aws_s3_bucket.logs",
            controls=("CC6.1", "A.8.15", "DORA-Art-9", "AU-2"),
        ),
        FindingIR(
            finding_id="f-expiring",
            tool="checkov",
            rule_id="CKV_AWS_20",
            severity=Severity.MEDIUM,
            message="S3 bucket has public read ACL",
            fingerprint="fp-expiring-002",
            file_path="infra/s3.tf",
            start_line=28,
            controls=("CC6.7", "A.8.24"),
        ),
        FindingIR(
            finding_id="f-expired",
            tool="trivy",
            rule_id="CVE-2025-1234",
            severity=Severity.CRITICAL,
            message="OpenSSL vulnerability in base image",
            fingerprint="fp-expired-003",
            file_path="Dockerfile",
            start_line=1,
            controls=("CC7.1", "A.8.8", "DORA-Art-10", "SI-2"),
        ),
        FindingIR(
            finding_id="f-invalid-sod",
            tool="trivy",
            rule_id="CVE-2025-9999",
            severity=Severity.HIGH,
            message="Self-approved waiver must not suppress",
            fingerprint="fp-sod-004",
            file_path="Dockerfile",
            start_line=5,
            controls=("CC7.2",),
        ),
        FindingIR(
            finding_id="f-unwaived",
            tool="checkov",
            rule_id="CKV_GCP_62",
            severity=Severity.HIGH,
            message="GCS bucket should log access",
            fingerprint="fp-unwaived-005",
            file_path="infra/gcs.tf",
            start_line=7,
            controls=("CC6.1", "A.8.15", "DORA-Art-9"),
        ),
    ]


def _sample_exceptions() -> list[ExceptionEntry]:
    return [
        ExceptionEntry(
            id="EXC-001",
            rule_id="CKV_AWS_18",
            tool="checkov",
            fingerprint="fp-active-001",
            requester="alice",
            approver="bob",
            created_at=NOW - timedelta(days=10),
            expires_at=NOW + timedelta(days=20),
            justification="Dedicated CloudTrail data events cover access logging",
            compensating_control="CloudTrail S3 data events enabled with 365d retention",
            ticket="SEC-101",
            controls=("CC6.1", "A.8.15", "DORA-Art-9"),
            renewals=(
                RenewalEntry(
                    renewed_at=NOW - timedelta(days=2),
                    previous_expires_at=NOW + timedelta(days=20),
                    new_expires_at=NOW + timedelta(days=25),
                    requester="alice",
                    approver="bob",
                    reason="Migration window extended by 15 days",
                    ticket="SEC-101",
                ),
            ),
        ),
        ExceptionEntry(
            id="EXC-002",
            rule_id="CKV_AWS_20",
            tool="checkov",
            file_path="infra/s3.tf",
            requester="alice",
            approver="carol",
            created_at=NOW - timedelta(days=25),
            expires_at=NOW + timedelta(days=3),
            justification="Temporary public static docs bucket during cutover",
            compensating_control="CloudFront WAF + read-only bucket policy",
            ticket="SEC-102",
            controls=("CC6.7",),
        ),
        ExceptionEntry(
            id="EXC-003",
            rule_id="CVE-2025-1234",
            tool="trivy",
            fingerprint="fp-expired-003",
            requester="dave",
            approver="bob",
            created_at=NOW - timedelta(days=30),
            expires_at=NOW - timedelta(days=1),
            justification="Awaiting upstream base image patch",
            compensating_control="Ingress mTLS restricted to internal mesh",
            ticket="SEC-103",
            controls=("CC7.1", "DORA-Art-10"),
        ),
        ExceptionEntry(
            id="EXC-004",
            rule_id="CVE-2025-9999",
            tool="trivy",
            fingerprint="fp-sod-004",
            requester="eve",
            approver="eve",
            created_at=NOW - timedelta(days=5),
            expires_at=NOW + timedelta(days=10),
            justification="Self-approved attempt",
            compensating_control="None",
            ticket="SEC-104",
        ),
    ]


def _sample_report(findings: list[FindingIR]) -> GateReport:
    return GateReport(
        evaluated_at=NOW,
        passed=False,
        total_findings=len(findings),
        suppressed_findings=2,
        unwaived_findings=(findings[2], findings[3], findings[4]),
        evaluations=(
            ExceptionEvaluation(
                exception_id="EXC-001",
                status=ExceptionStatus.ACTIVE,
                matched_finding_ids=("f-active",),
                days_remaining=25,
                sod_verified=True,
                signature_verified=True,
            ),
            ExceptionEvaluation(
                exception_id="EXC-002",
                status=ExceptionStatus.EXPIRING_SOON,
                matched_finding_ids=("f-expiring",),
                days_remaining=3,
                sod_verified=True,
                signature_verified=False,
            ),
            ExceptionEvaluation(
                exception_id="EXC-003",
                status=ExceptionStatus.EXPIRED,
                matched_finding_ids=("f-expired",),
                reasons=("Exception expired 1 day ago",),
                days_remaining=-1,
                sod_verified=True,
            ),
            ExceptionEvaluation(
                exception_id="EXC-004",
                status=ExceptionStatus.INVALID_SOD,
                matched_finding_ids=("f-invalid-sod",),
                reasons=("requester and approver must be distinct",),
                days_remaining=10,
                sod_verified=False,
            ),
        ),
        mutations=(
            DiffMutation(
                exception_id="EXC-001",
                kind=DiffMutationKind.EXTEND_TTL,
                field="expires_at",
                before="2026-06-25T12:00:00+00:00",
                after="2026-07-10T12:00:00+00:00",
                summary="Extended TTL by 15 days",
            ),
        ),
        policy_violations=(
            "EXC-003 is expired and cannot suppress f-expired",
            "EXC-004 failed SoD verification",
        ),
        warnings=("EXC-002 expires in 3 days",),
    )


def _sample_raw_sarif() -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Checkov"}},
                "results": [
                    {
                        "ruleId": "CKV_AWS_18",
                        "message": {"text": "Ensure S3 bucket has access logging enabled"},
                        "partialFingerprints": {"primary": "fp-active-001"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "infra/s3.tf"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                        "suppressions": [
                            {
                                "kind": "inSource",
                                "justification": "Pre-existing developer comment",
                            }
                        ],
                    },
                    {
                        "ruleId": "CKV_AWS_20",
                        "message": {"text": "S3 bucket has public read ACL"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./infra/s3.tf"},
                                    "region": {"startLine": 28},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "CKV_GCP_62",
                        "message": {"text": "GCS bucket should log access"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "infra/gcs.tf"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    },
                ],
            },
            {
                "tool": {"driver": {"name": "Trivy"}},
                "results": [
                    {
                        "ruleId": "CVE-2025-1234",
                        "message": {"text": "OpenSSL vulnerability in base image"},
                        "fingerprints": {"waiverctl": "fp-expired-003"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "Dockerfile"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "CVE-2025-9999",
                        "message": {"text": "Self-approved waiver must not suppress"},
                        "fingerprints": {"waiverctl": "fp-sod-004"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "Dockerfile"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                ],
            },
        ],
    }


class TestSarifExporter:
    def test_injects_only_valid_waivers_and_preserves_original(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)
        raw = _sample_raw_sarif()
        raw_snapshot = copy.deepcopy(raw)
        exc_map = {e.id: e for e in exceptions}

        enriched = enrich_sarif(raw, findings, report, exc_map)

        # Input must not be mutated.
        assert raw == raw_snapshot

        checkov_results = enriched["runs"][0]["results"]
        trivy_results = enriched["runs"][1]["results"]

        # Active waiver (EXC-001) injects external accepted suppression while preserving inSource.
        sup_active = checkov_results[0]["suppressions"]
        assert len(sup_active) == 2
        assert sup_active[0]["kind"] == "inSource"
        assert sup_active[1]["kind"] == "external"
        assert sup_active[1]["status"] == "accepted"
        assert "EXC-001" in sup_active[1]["justification"]
        assert sup_active[1]["properties"]["waiverctl"]["sod_verified"] is True

        # Expiring-soon waiver (EXC-002) is still valid for suppression.
        sup_expiring = checkov_results[1]["suppressions"]
        assert len(sup_expiring) == 1
        assert sup_expiring[0]["kind"] == "external"
        assert sup_expiring[0]["status"] == "accepted"
        assert sup_expiring[0]["properties"]["waiverctl"]["exception_id"] == "EXC-002"

        # Unwaived finding stays unsuppressed.
        assert "suppressions" not in checkov_results[2]

        # Expired (EXC-003) and Invalid SoD (EXC-004) MUST remain unsuppressed.
        assert "suppressions" not in trivy_results[0]
        assert "suppressions" not in trivy_results[1]

    def test_idempotent_and_deterministic(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)
        exc_map = {e.id: e for e in exceptions}

        once = enrich_sarif(_sample_raw_sarif(), findings, report, exc_map)
        twice = enrich_sarif(once, list(reversed(findings)), report, exc_map)

        assert json.dumps(once, sort_keys=True) == json.dumps(twice, sort_keys=True)

    def test_multi_file_sarif_coords_do_not_cross_contaminate(self) -> None:
        # Both files emit (run_index=0, result_index=0); file A is waived, file B is unwaived.
        finding_a = FindingIR(
            finding_id="checkov:CKV_AWS_18:aaa",
            tool="checkov",
            rule_id="CKV_AWS_18",
            severity=Severity.HIGH,
            message="Bucket A logging",
            fingerprint="fp-file-a",
            file_path="infra/a.tf",
            start_line=10,
            metadata={"run_index": 0, "result_index": 0},
        )
        finding_b_other_tool = FindingIR(
            finding_id="trivy:CVE-2024-45337:bbb",
            tool="trivy",
            rule_id="CVE-2024-45337",
            severity=Severity.CRITICAL,
            message="Unwaived Trivy CVE",
            fingerprint="fp-file-b-trivy",
            file_path="Dockerfile",
            start_line=1,
            metadata={"run_index": 0, "result_index": 0},
        )
        finding_c_same_rule_other_path = FindingIR(
            finding_id="checkov:CKV_AWS_18:ccc",
            tool="checkov",
            rule_id="CKV_AWS_18",
            severity=Severity.HIGH,
            message="Bucket B logging (unwaived)",
            fingerprint="fp-file-c",
            file_path="infra/b.tf",
            start_line=10,
            metadata={"run_index": 0, "result_index": 0},
        )
        all_findings = [finding_a, finding_b_other_tool, finding_c_same_rule_other_path]

        exc_a = ExceptionEntry(
            id="EXC-FILE-A",
            rule_id="CKV_AWS_18",
            tool="checkov",
            file_path="infra/a.tf",
            requester="alice",
            approver="bob",
            created_at=NOW - timedelta(days=5),
            expires_at=NOW + timedelta(days=25),
            justification="Waived only for infra/a.tf",
            compensating_control="CloudTrail logging",
            ticket="SEC-201",
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=3,
            suppressed_findings=1,
            unwaived_findings=(finding_b_other_tool, finding_c_same_rule_other_path),
            evaluations=(
                ExceptionEvaluation(
                    exception_id=exc_a.id,
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(finding_a.finding_id,),
                    days_remaining=25,
                    sod_verified=True,
                ),
            ),
        )
        exc_map = {exc_a.id: exc_a}

        sarif_a: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Checkov"}},
                    "results": [
                        {
                            "ruleId": "CKV_AWS_18",
                            "message": {"text": "Bucket A logging"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "./infra/a.tf"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        sarif_b_trivy: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Trivy"}},
                    "results": [
                        {
                            "ruleId": "CVE-2024-45337",
                            "message": {"text": "Unwaived Trivy CVE"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "Dockerfile"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        sarif_c_same_rule: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Checkov"}},
                    "results": [
                        {
                            "ruleId": "CKV_AWS_18",
                            "message": {"text": "Bucket B logging (unwaived)"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "infra/b.tf"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }

        enriched_a = enrich_sarif(sarif_a, all_findings, report, exc_map)
        enriched_b = enrich_sarif(sarif_b_trivy, all_findings, report, exc_map)
        enriched_c = enrich_sarif(sarif_c_same_rule, all_findings, report, exc_map)

        # File A's (0,0) is suppressed with EXC-FILE-A only.
        sups_a = enriched_a["runs"][0]["results"][0]["suppressions"]
        assert len(sups_a) == 1
        assert sups_a[0]["properties"]["waiverctl"]["exception_id"] == "EXC-FILE-A"

        # File B's (0,0) (different tool/rule) and File C's (0,0) (same tool/rule, different path)
        # MUST NOT be suppressed by File A's waiver.
        assert "suppressions" not in enriched_b["runs"][0]["results"][0]
        assert "suppressions" not in enriched_c["runs"][0]["results"][0]

    def test_strips_stale_waiverctl_suppressions_when_waiver_expires(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        exc_map = {e.id: e for e in exceptions}

        # First pass: EXC-001 (with pre-existing inSource) and EXC-002 (no other suppressions)
        # are both valid and injected into the SARIF document.
        initial_report = _sample_report(findings)
        enriched_once = enrich_sarif(_sample_raw_sarif(), findings, initial_report, exc_map)
        assert len(enriched_once["runs"][0]["results"][0]["suppressions"]) == 2
        assert len(enriched_once["runs"][0]["results"][1]["suppressions"]) == 1

        # Second pass: both waivers have expired -> stale waiverctl suppressions must be stripped.
        expired_report = GateReport(
            evaluated_at=NOW + timedelta(days=30),
            passed=False,
            total_findings=len(findings),
            suppressed_findings=0,
            unwaived_findings=tuple(findings),
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-001",
                    status=ExceptionStatus.EXPIRED,
                    matched_finding_ids=("f-active",),
                    reasons=("Expired",),
                    days_remaining=-5,
                    sod_verified=True,
                ),
                ExceptionEvaluation(
                    exception_id="EXC-002",
                    status=ExceptionStatus.EXPIRED,
                    matched_finding_ids=("f-expiring",),
                    reasons=("Expired",),
                    days_remaining=-27,
                    sod_verified=True,
                ),
            ),
        )
        re_enriched = enrich_sarif(enriched_once, findings, expired_report, exc_map)

        # Result 0 keeps its non-waiverctl inSource suppression only.
        res0_sups = re_enriched["runs"][0]["results"][0]["suppressions"]
        assert len(res0_sups) == 1
        assert res0_sups[0]["kind"] == "inSource"

        # Result 1 had only a waiverctl suppression -> suppressions key must be removed.
        assert "suppressions" not in re_enriched["runs"][0]["results"][1]


class TestOscalExporter:
    def test_build_and_validate_oscal_1_1_2_bundle(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)

        bundle = build_oscal_bundle(report, findings, exceptions, system_name="payments-prod")
        validate_oscal_bundle(bundle)

        ar = bundle["assessment-results"]["assessment-results"]
        poam = bundle["poam"]["plan-of-action-and-milestones"]

        assert ar["metadata"]["oscal-version"] == "1.1.2"
        assert poam["metadata"]["oscal-version"] == "1.1.2"

        result_obj = ar["results"][0]
        assert len(result_obj["observations"]) == len(findings)
        assert len(result_obj["findings"]) == len(findings)
        assert len(result_obj["risks"]) == len(findings)
        assert len(poam["poam-items"]) == len(findings)

        risks_by_status: dict[str, list[dict[str, Any]]] = {}
        for r in result_obj["risks"]:
            risks_by_status.setdefault(r["status"], []).append(r)

        # 2 valid waivers (ACTIVE + EXPIRING_SOON) -> deviation-approved with milestones.
        assert len(risks_by_status["deviation-approved"]) == 2
        for dev_risk in risks_by_status["deviation-approved"]:
            assert dev_risk["remediations"][0]["tasks"][0]["type"] == "milestone"
            assert "deadline" in dev_risk

        # 3 unwaived/expired/invalid -> open risks.
        assert len(risks_by_status["open"]) == 3

        # Renewals recorded in EXC-001 risk-log.
        exc1_risk = next(
            r for r in risks_by_status["deviation-approved"] if "EXC-001" in r["title"]
        )
        assert len(exc1_risk["risk-log"]["entries"]) == 2

        # POA&M items reflect both waived (with milestone-due-date) and open items.
        waived_poam = [p for p in poam["poam-items"] if p["title"].startswith("[WAIVED]")]
        open_poam = [p for p in poam["poam-items"] if p["title"].startswith("[OPEN]")]
        assert len(waived_poam) == 2
        assert len(open_poam) == 3
        for item in waived_poam:
            prop_names = {p["name"] for p in item["props"]}
            assert "milestone-due-date" in prop_names

    def test_oscal_bundle_is_deterministic_across_input_orderings(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)

        b1 = build_oscal_bundle(report, findings, exceptions)
        b2 = build_oscal_bundle(report, list(reversed(findings)), list(reversed(exceptions)))

        assert json.dumps(b1, sort_keys=True) == json.dumps(b2, sort_keys=True)

    def test_validate_oscal_bundle_rejects_invalid_payloads(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)

        bad_version = build_oscal_bundle(report, findings, exceptions)
        bad_version["assessment-results"]["assessment-results"]["metadata"]["oscal-version"] = (
            "1.0.4"
        )
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bad_version)

        bad_uuid = build_oscal_bundle(report, findings, exceptions)
        bad_uuid["poam"]["plan-of-action-and-milestones"]["uuid"] = "not-a-uuid"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bad_uuid)

        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle({"assessment-results": {}})


class TestAuditExporter:
    def test_build_audit_json_registers_and_continuity_diff(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        current_report = _sample_report(findings)

        previous_report = GateReport(
            evaluated_at=NOW - timedelta(days=7),
            passed=True,
            total_findings=4,
            suppressed_findings=3,
            unwaived_findings=(findings[3],),
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-001",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-active",),
                    days_remaining=32,
                    sod_verified=True,
                ),
                ExceptionEvaluation(
                    exception_id="EXC-002",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=("f-expiring",),
                    days_remaining=10,
                    sod_verified=True,
                ),
                ExceptionEvaluation(
                    exception_id="EXC-003",
                    status=ExceptionStatus.EXPIRING_SOON,
                    matched_finding_ids=("f-expired",),
                    days_remaining=6,
                    sod_verified=True,
                ),
            ),
        )

        audit = build_audit_json(
            current_report,
            findings,
            exceptions,
            previous_report=previous_report,
        )

        assert audit["gate_summary"]["passed"] is False
        assert audit["gate_summary"]["active_exceptions"] == 1
        assert audit["gate_summary"]["expiring_soon_exceptions"] == 1
        assert audit["gate_summary"]["expired_exceptions"] == 1
        assert audit["gate_summary"]["invalid_or_violating_exceptions"] == 1

        # Framework registers populated for SOC 2, ISO 27001, DORA, and NIST 800-53.
        regs = audit["framework_registers"]
        assert regs["soc2"]["control_count"] >= 4
        assert regs["iso27001"]["control_count"] >= 3
        assert regs["dora"]["control_count"] >= 2
        assert regs["nist_800_53"]["control_count"] >= 2

        cc67 = next(c for c in regs["soc2"]["controls"] if c["control_id"] == "CC6.7")
        assert cc67["status"] == "waived"
        cc71 = next(c for c in regs["soc2"]["controls"] if c["control_id"] == "CC7.1")
        assert cc71["status"] == "non_compliant"

        # Type II continuity window diff checks.
        cw = audit["continuity_window"]
        assert cw is not None
        assert cw["duration_hours"] == 168.0
        assert cw["gate_status_transition"] == "PASS -> FAIL"
        assert cw["continuous_compliance"] is False
        assert cw["newly_expired_exceptions"] == ["EXC-003"]
        assert cw["newly_added_exceptions"] == ["EXC-004"]
        assert cw["newly_introduced_unwaived"] == ["f-expired", "f-unwaived"]
        assert cw["persistent_unwaived"] == ["f-invalid-sod"]
        assert cw["remediated_or_waived"] == []

    def test_render_audit_markdown_is_deterministic_and_complete(self) -> None:
        findings = _sample_findings()
        exceptions = _sample_exceptions()
        report = _sample_report(findings)

        md1 = render_audit_markdown(report, findings, exceptions)
        md2 = render_audit_markdown(
            report, list(reversed(findings)), list(reversed(exceptions))
        )

        assert md1 == md2
        assert "# Waiverctl Governance & Risk-Acceptance Audit Register" in md1
        assert "## Compliance Framework Registers" in md1
        assert "SOC 2" in md1
        assert "ISO 27001:2022" in md1
        assert "DORA" in md1
        assert "`EXC-001`" in md1
        assert "`f-unwaived`" in md1
        assert "## Policy Violations" in md1
        assert "## Warnings" in md1


class TestExportHardeningRegressions:
    def test_sarif_rejects_boolean_start_line(self) -> None:
        from waiverctl.export_sarif import _extract_result_location

        result = {
            "ruleId": "CKV_AWS_18",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "infra/s3.tf"},
                        "region": {"startLine": True},
                    }
                }
            ],
        }
        file_path, start_line, _ = _extract_result_location(result)
        assert file_path == "infra/s3.tf"
        assert start_line is None

    def test_oscal_empty_findings_and_hardening_invariants(self) -> None:
        empty_report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )
        empty_bundle = build_oscal_bundle(empty_report, [], [])
        validate_oscal_bundle(empty_bundle)
        result_obj = empty_bundle["assessment-results"]["assessment-results"]["results"][0]
        poam = empty_bundle["poam"]["plan-of-action-and-milestones"]
        assert "observations" not in result_obj
        assert "findings" not in result_obj
        assert "risks" not in result_obj
        assert "poam-items" not in poam

        bad_nl = copy.deepcopy(empty_bundle)
        bad_nl["poam"]["plan-of-action-and-milestones"]["uuid"] += "\n"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bad_nl)

        f = FindingIR(
            finding_id="f-space",
            tool="My Scanner v2",
            rule_id="R-1",
            severity=Severity.HIGH,
            message="Test finding",
            fingerprint="fp-space",
        )
        rep = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f,),
        )
        bundle = build_oscal_bundle(rep, [f], [])
        validate_oscal_bundle(bundle)
        facets = bundle["poam"]["plan-of-action-and-milestones"]["risks"][0][
            "characterizations"
        ][0]["facets"]
        rule_facet = next(x for x in facets if x["name"] == "rule-id")
        assert " " not in rule_facet["system"]
        bundle["poam"]["plan-of-action-and-milestones"]["risks"][0]["status"] = "closed"
        assert (
            bundle["assessment-results"]["assessment-results"]["results"][0]["risks"][0]["status"]
            == "open"
        )

    def test_audit_inverted_window_severity_breakdown_controls_and_md_escaping(self) -> None:
        prev = GateReport(evaluated_at=NOW, passed=True, total_findings=0, suppressed_findings=0)
        curr = GateReport(
            evaluated_at=NOW - timedelta(hours=1),
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )
        with pytest.raises(ValueError):
            build_audit_json(curr, [], [], previous_report=prev)

        f_pci = FindingIR(
            finding_id="f-1` [x](https://evil.test) `",
            tool="trivy",
            rule_id="CVE-1",
            severity=Severity.CRITICAL,
            message="Crit",
            fingerprint="fp-pci",
            controls=("PCI-DSS-3.4", "CIS-1.1", "CC6.1", "soc2-cc6.1"),
        )
        rep = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(f_pci,),
            policy_violations=("breach\n## Forged",),
            warnings=("warn\r## ForgedWarn",),
        )
        audit = build_audit_json(rep, [f_pci], [])
        assert audit["gate_summary"]["unwaived_critical"] == 1
        assert audit["gate_summary"]["unwaived_by_severity"]["critical"] == 1
        assert audit["framework_registers"]["pci_dss"]["unwaived_count"] == 1
        assert audit["framework_registers"]["cis"]["unwaived_count"] == 1
        assert audit["framework_registers"]["soc2"]["finding_count"] == 1

        md = render_audit_markdown(rep, [f_pci], [])
        assert "\r" not in md
        assert "## Forged" not in md.splitlines()
        assert "## ForgedWarn" not in md.splitlines()
        assert "` [x](https://evil.test) `" not in md
