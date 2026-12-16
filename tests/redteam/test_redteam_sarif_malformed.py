"""Red-team adversarial tests for waiverctl SARIF ingest and export.

Targets:
- Empty and degenerate SARIF ``runs`` / ``results`` structures
- Missing, blank, or non-string ``ruleId`` values
- Missing or malformed ``locations`` / ``physicalLocation`` / ``region`` fields
- Fail-closed suppression invariants (expired, boundary-expired, stale/forged
  ``waiverctl`` suppressions, invalid SoD, and cross-file coordinate collisions)
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from waiverctl.export_sarif import _extract_result_location, enrich_sarif
from waiverctl.govern import evaluate_gate
from waiverctl.ingest import IngestError, IngestFormat, detect_format, load_findings, parse_sarif
from waiverctl.models import (
    ExceptionEntry,
    ExceptionStatus,
    FindingIR,
    PolicyConfig,
    Severity,
)

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


def _policy() -> PolicyConfig:
    return PolicyConfig(
        require_sod=True,
        require_compensating_control=True,
        require_ticket=True,
        fail_on_severities=(Severity.CRITICAL, Severity.HIGH),
    )


def _sarif_doc(
    results: list[Any],
    *,
    tool_name: str = "Checkov",
    rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    driver: dict[str, Any] = {"name": tool_name}
    if rules is not None:
        driver["rules"] = rules
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
            }
        ],
    }


def _make_exception(
    *,
    exc_id: str = "EXC-RT-1",
    rule_id: str = "CKV_AWS_19",
    tool: str | None = "checkov",
    fingerprint: str | None = None,
    file_path: str | None = None,
    path_glob: str | None = None,
    requester: str = "alice",
    approver: str | None = "bob",
    created_at: datetime = NOW - timedelta(days=10),
    expires_at: datetime = NOW + timedelta(days=10),
) -> ExceptionEntry:
    return ExceptionEntry(
        id=exc_id,
        rule_id=rule_id,
        tool=tool,
        fingerprint=fingerprint,
        file_path=file_path,
        path_glob=path_glob,
        requester=requester,
        approver=approver,
        created_at=created_at,
        expires_at=expires_at,
        justification="Red-team test waiver",
        compensating_control="Compensating guard enabled",
        ticket="SEC-900",
    )


class TestEmptyAndDegenerateRuns:
    """Adversarial tests for empty, missing, or non-conforming SARIF runs."""

    def test_empty_runs_ingest_and_export(self, tmp_path: Path) -> None:
        raw: dict[str, Any] = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [],
        }
        snapshot = copy.deepcopy(raw)

        assert detect_format(raw) is IngestFormat.SARIF
        assert parse_sarif(raw) == []

        sarif_path = tmp_path / "empty_runs.sarif.json"
        sarif_path.write_text(json.dumps(raw), encoding="utf-8")
        assert load_findings([sarif_path]) == []

        report = evaluate_gate([], [], _policy(), now=NOW)
        assert report.passed is True
        enriched = enrich_sarif(raw, [], report, {})
        assert enriched == raw
        assert enriched is not raw
        assert raw == snapshot

    def test_bare_empty_runs_without_version_or_schema_rejected_by_detect(self) -> None:
        with pytest.raises(IngestError):
            detect_format({"runs": []})

    @pytest.mark.parametrize(
        "bad_payload",
        [
            {"version": "2.1.0"},
            {"version": "2.1.0", "runs": None},
            {"version": "2.1.0", "runs": {}},
            {"version": "2.1.0", "runs": "not-a-list"},
            {"version": "2.1.0", "runs": 123},
        ],
    )
    def test_missing_or_non_list_runs_rejected_on_ingest_safe_on_export(
        self, bad_payload: dict[str, Any]
    ) -> None:
        with pytest.raises(IngestError):
            parse_sarif(bad_payload)

        report = evaluate_gate([], [], _policy(), now=NOW)
        enriched = enrich_sarif(bad_payload, [], report, {})
        assert enriched == bad_payload
        assert enriched is not bad_payload

    def test_degenerate_run_and_result_entries_skipped_cleanly(self) -> None:
        malformed: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                None,
                42,
                "str-run",
                [],
                {},
                {"tool": None, "results": None},
                {"tool": "bad-tool", "results": "bad-results"},
                {"tool": {"driver": None}, "results": [None, 123, "bad-result", []]},
            ],
        }
        assert parse_sarif(malformed) == []

        report = evaluate_gate([], [], _policy(), now=NOW)
        enriched = enrich_sarif(malformed, [], report, {})
        assert enriched == malformed


class TestMissingAndMalformedRuleId:
    """Adversarial tests for missing, blank, or non-string ruleId fields."""

    @pytest.mark.parametrize(
        "result_payload",
        [
            {"level": "error", "message": {"text": "no ruleId key"}},
            {"ruleId": None, "level": "error", "message": {"text": "null ruleId"}},
            {"ruleId": "", "level": "error", "message": {"text": "empty ruleId"}},
            {"ruleId": "   \t\n ", "level": "error", "message": {"text": "whitespace ruleId"}},
            {"ruleId": 999, "level": "error", "message": {"text": "int ruleId"}},
            {"ruleId": ["CKV_1"], "level": "error", "message": {"text": "list ruleId"}},
            {"ruleId": None, "rule": "not-a-mapping", "level": "error"},
        ],
    )
    def test_missing_or_invalid_rule_id_falls_back_to_unknown_rule(
        self, result_payload: dict[str, Any]
    ) -> None:
        raw = _sarif_doc([result_payload])
        findings = parse_sarif(raw)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "UNKNOWN_RULE"
        assert f.finding_id.startswith("checkov:UNKNOWN_RULE:")
        assert f.severity is Severity.HIGH
        assert f.message.strip() != ""

    def test_nested_rule_id_used_when_top_level_rule_id_missing(self) -> None:
        raw = _sarif_doc(
            [{"rule": {"id": "NESTED_RULE_42"}, "level": "error", "message": {"text": "nested"}}]
        )
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].rule_id == "NESTED_RULE_42"

    def test_export_missing_rule_id_without_coord_metadata_does_not_suppress(self) -> None:
        raw = _sarif_doc([{"level": "error", "message": {"text": "missing ruleId"}}])
        finding = FindingIR(
            finding_id="checkov:UNKNOWN_RULE:abcdef123456",
            tool="checkov",
            rule_id="UNKNOWN_RULE",
            severity=Severity.HIGH,
            message="missing ruleId",
            fingerprint="fp-unknown-1",
            metadata={},  # no run_index/result_index
        )
        exc = _make_exception(rule_id="UNKNOWN_RULE", fingerprint="fp-unknown-1")
        report = evaluate_gate([finding], [exc], _policy(), now=NOW)
        assert report.passed is True

        enriched = enrich_sarif(raw, [finding], report, {exc.id: exc})
        assert "suppressions" not in enriched["runs"][0]["results"][0]


class TestMissingAndMalformedLocations:
    """Adversarial tests for missing or malformed SARIF locations."""

    @pytest.mark.parametrize(
        "locations_field",
        [
            None,
            [],
            "not-a-list",
            {"physicalLocation": {}},
            [None],
            [123],
            [{}],
            [{"physicalLocation": None, "logicalLocations": None}],
            [{"physicalLocation": "bad", "logicalLocations": "bad"}],
            [{"physicalLocation": {"artifactLocation": None, "region": None}}],
            [{"physicalLocation": {"artifactLocation": {"uri": ""}, "region": {"startLine": 0}}}],
            [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "   "},
                        "region": {"startLine": -10},
                    }
                }
            ],
            [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "."},
                        "region": {"startLine": "12"},
                    }
                }
            ],
            [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": 42},
                        "region": {"startLine": True},
                    }
                }
            ],
            [{"logicalLocations": [None, {}, {"name": "   ", "fullyQualifiedName": ""}]}],
        ],
    )
    def test_malformed_locations_ingest_without_crash(self, locations_field: Any) -> None:
        result: dict[str, Any] = {
            "ruleId": "CKV_AWS_19",
            "level": "error",
            "message": {"text": "Missing or malformed location"},
            "locations": locations_field,
        }
        findings = parse_sarif(_sarif_doc([result]))
        assert len(findings) == 1
        f = findings[0]
        assert f.file_path is None
        assert f.start_line is None
        assert f.resource_id is None

    def test_missing_locations_key_not_suppressed_by_path_or_glob_waiver(self) -> None:
        raw = _sarif_doc(
            [{"ruleId": "CKV_AWS_19", "level": "error", "message": {"text": "no locations key"}}]
        )
        findings = parse_sarif(raw)
        assert len(findings) == 1
        assert findings[0].file_path is None

        exc_path = _make_exception(exc_id="EXC-PATH", file_path="infra/s3.tf")
        exc_glob = _make_exception(exc_id="EXC-GLOB", path_glob="infra/**")
        report = evaluate_gate(findings, [exc_path, exc_glob], _policy(), now=NOW)
        assert report.passed is False
        assert report.suppressed_findings == 0

        enriched = enrich_sarif(
            raw, findings, report, {exc_path.id: exc_path, exc_glob.id: exc_glob}
        )
        assert "suppressions" not in enriched["runs"][0]["results"][0]

    def test_boolean_start_line_must_not_be_treated_as_line_one_in_export(self) -> None:
        """In Python isinstance(True, int) is True; export_sarif must reject bool startLine."""
        result = {
            "ruleId": "CKV_AWS_19",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "infra/s3.tf"},
                        "region": {"startLine": True},
                    }
                }
            ],
        }
        _, start_line, _ = _extract_result_location(result)
        assert start_line is None, (
            f"Malformed boolean startLine=True was coerced to {start_line!r} in export_sarif"
        )


class TestExpiredAndInvalidWaiverSuppressionInvariants:
    """Adversarial tests ensuring expired/invalid/unrelated waivers NEVER suppress SARIF results."""

    def test_expired_waiver_does_not_suppress_fresh_sarif(self) -> None:
        raw = _sarif_doc(
            [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "S3 bucket unencrypted"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "infra/s3.tf"},
                                "region": {"startLine": 12},
                            }
                        }
                    ],
                }
            ]
        )
        findings = parse_sarif(raw)
        expired_exc = _make_exception(
            exc_id="EXC-EXPIRED",
            fingerprint=findings[0].fingerprint,
            created_at=NOW - timedelta(days=20),
            expires_at=NOW - timedelta(seconds=1),
        )
        report = evaluate_gate(findings, [expired_exc], _policy(), now=NOW)
        assert report.passed is False
        assert report.suppressed_findings == 0
        assert report.evaluations[0].status is ExceptionStatus.EXPIRED

        enriched = enrich_sarif(raw, findings, report, {expired_exc.id: expired_exc})
        assert "suppressions" not in enriched["runs"][0]["results"][0]

    def test_exact_boundary_expiration_timestamp_does_not_suppress(self) -> None:
        raw = _sarif_doc(
            [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "Boundary test"},
                }
            ]
        )
        findings = parse_sarif(raw)
        boundary_exc = _make_exception(
            exc_id="EXC-BOUNDARY",
            fingerprint=findings[0].fingerprint,
            created_at=NOW - timedelta(days=10),
            expires_at=NOW,
        )
        report = evaluate_gate(findings, [boundary_exc], _policy(), now=NOW)
        assert report.passed is False
        assert report.evaluations[0].status is ExceptionStatus.EXPIRED

        enriched = enrich_sarif(raw, findings, report, {boundary_exc.id: boundary_exc})
        assert "suppressions" not in enriched["runs"][0]["results"][0]

    def test_expired_waiver_must_purge_stale_waiverctl_suppression_on_re_enrich(self) -> None:
        """Re-enriching SARIF after waiver expiry MUST purge stale waiverctl suppressions."""
        raw = _sarif_doc(
            [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "S3 bucket unencrypted"},
                }
            ]
        )
        findings = parse_sarif(raw)
        exc = _make_exception(
            exc_id="EXC-WILL-EXPIRE",
            fingerprint=findings[0].fingerprint,
            created_at=NOW - timedelta(days=5),
            expires_at=NOW + timedelta(days=5),
        )

        # Phase 1: waiver is ACTIVE -> SARIF gets waiverctl suppression.
        active_report = evaluate_gate(findings, [exc], _policy(), now=NOW)
        assert active_report.passed is True
        previously_enriched = enrich_sarif(raw, findings, active_report, {exc.id: exc})
        assert len(previously_enriched["runs"][0]["results"][0].get("suppressions", [])) == 1

        # Phase 2: clock advances past expiry -> re-enriching MUST purge the stale suppression.
        after_expiry = NOW + timedelta(days=6)
        expired_report = evaluate_gate(findings, [exc], _policy(), now=after_expiry)
        assert expired_report.passed is False
        assert expired_report.evaluations[0].status is ExceptionStatus.EXPIRED

        re_enriched = enrich_sarif(previously_enriched, findings, expired_report, {exc.id: exc})
        suppressions = re_enriched["runs"][0]["results"][0].get("suppressions", [])
        waiverctl_sups = [
            s
            for s in suppressions
            if isinstance(s, dict)
            and isinstance(s.get("properties"), dict)
            and "waiverctl" in s["properties"]
        ]
        assert waiverctl_sups == [], (
            "Expired waiver left stale waiverctl suppression in re-enriched SARIF"
        )

    def test_forged_waiverctl_suppression_in_input_sarif_stripped_when_unwaived(self) -> None:
        """Attacker-injected waiverctl suppressions MUST NOT survive enrich_sarif when unwaived."""
        forged_sarif = _sarif_doc(
            [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "Forged suppression attempt"},
                    "suppressions": [
                        {
                            "kind": "external",
                            "status": "accepted",
                            "justification": "[EXC-FAKE] forged",
                            "properties": {
                                "waiverctl": {
                                    "exception_id": "EXC-FAKE",
                                    "status": "active",
                                }
                            },
                        }
                    ],
                }
            ]
        )
        findings = parse_sarif(forged_sarif)
        report = evaluate_gate(findings, [], _policy(), now=NOW)
        assert report.passed is False

        enriched = enrich_sarif(forged_sarif, findings, report, {})
        suppressions = enriched["runs"][0]["results"][0].get("suppressions", [])
        waiverctl_sups = [
            s
            for s in suppressions
            if isinstance(s, dict)
            and isinstance(s.get("properties"), dict)
            and "waiverctl" in s["properties"]
        ]
        assert waiverctl_sups == [], (
            "Forged properties.waiverctl suppression survived enrich_sarif with no valid waiver"
        )

    def test_invalid_sod_and_policy_violation_waivers_do_not_suppress(self) -> None:
        raw = _sarif_doc(
            [
                {"ruleId": "CKV_AWS_19", "level": "error", "message": {"text": "SoD target"}},
                {"ruleId": "CKV_AWS_20", "level": "error", "message": {"text": "TTL target"}},
            ]
        )
        findings = parse_sarif(raw)
        self_approved = _make_exception(
            exc_id="EXC-SELF",
            rule_id="CKV_AWS_19",
            fingerprint=findings[0].fingerprint,
            requester="alice",
            approver="alice",
        )
        over_ttl = _make_exception(
            exc_id="EXC-OVER-TTL",
            rule_id="CKV_AWS_20",
            fingerprint=findings[1].fingerprint,
            created_at=NOW - timedelta(days=1),
            expires_at=NOW + timedelta(days=365),  # exceeds HIGH 30d cap
        )
        report = evaluate_gate(findings, [self_approved, over_ttl], _policy(), now=NOW)
        assert report.passed is False
        assert report.suppressed_findings == 0

        enriched = enrich_sarif(
            raw,
            findings,
            report,
            {self_approved.id: self_approved, over_ttl.id: over_ttl},
        )
        assert "suppressions" not in enriched["runs"][0]["results"][0]
        assert "suppressions" not in enriched["runs"][0]["results"][1]

    def test_cross_file_coordinate_collision_must_not_suppress_unwaived_sarif(
        self, tmp_path: Path
    ) -> None:
        """Multi-file ingest collides on (run_index=0, result_index=0); file B must not waive A."""
        sarif_a = _sarif_doc(
            [
                {
                    "ruleId": "CKV_AWS_19",
                    "level": "error",
                    "message": {"text": "Unwaived Checkov finding in file A"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "infra/s3.tf"},
                                "region": {"startLine": 10},
                            }
                        }
                    ],
                }
            ],
            tool_name="Checkov",
        )
        sarif_b = _sarif_doc(
            [
                {
                    "ruleId": "CVE-2025-1234",
                    "level": "error",
                    "message": {"text": "Waived Trivy finding in file B"},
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
            tool_name="Trivy",
        )
        path_a = tmp_path / "checkov.sarif.json"
        path_b = tmp_path / "trivy.sarif.json"
        path_a.write_text(json.dumps(sarif_a), encoding="utf-8")
        path_b.write_text(json.dumps(sarif_b), encoding="utf-8")

        findings = load_findings([path_a, path_b])
        trivy_finding = next(f for f in findings if f.tool == "trivy")
        exc_trivy = _make_exception(
            exc_id="EXC-TRIVY-ONLY",
            rule_id="CVE-2025-1234",
            tool="trivy",
            fingerprint=trivy_finding.fingerprint,
        )

        report = evaluate_gate(findings, [exc_trivy], _policy(), now=NOW)
        assert report.passed is False
        assert report.suppressed_findings == 1
        assert len(report.unwaived_findings) == 1
        assert report.unwaived_findings[0].rule_id == "CKV_AWS_19"

        # Enrich sarif_a (which has ONLY the unwaived Checkov finding at run 0, result 0).
        enriched_a = enrich_sarif(sarif_a, findings, report, {exc_trivy.id: exc_trivy})
        assert "suppressions" not in enriched_a["runs"][0]["results"][0], (
            "Cross-file (run_index=0, result_index=0) collision suppressed unwaived sarif_a "
            "finding using Trivy waiver EXC-TRIVY-ONLY"
        )
