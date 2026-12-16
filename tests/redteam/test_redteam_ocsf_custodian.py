"""Adversarial red-team tests for Prowler OCSF and Cloud Custodian ingestion.

Targets:
- Prowler OCSF status_code filtering (PASS excluded, MANUAL preserved, edge cases)
- Missing / malformed / wrong-typed fields in OCSF and Cloud Custodian payloads
- Unknown, empty, numeric-string, NaN, falsy, and nested severity handling
- Format detection precedence and fingerprint collision / silent finding drop
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from waiverctl.ingest import (
    IngestError,
    IngestFormat,
    detect_format,
    load_findings,
    parse_cloud_custodian,
    parse_prowler_ocsf,
)
from waiverctl.models import Severity


def _write_json(tmp_path: Path, name: str, payload: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class TestProwlerOcsfStatusFiltering:
    """PASS must be filtered out; MANUAL and non-PASS statuses must be preserved."""

    @pytest.mark.parametrize("status_code", ["PASS", "pass", "Pass", "  pAsS  "])
    def test_pass_variants_are_filtered_out(self, status_code: str) -> None:
        record = {
            "class_uid": 2003,
            "status_code": status_code,
            "severity": "Critical",
            "metadata": {"event_code": "s3_bucket_public_access"},
            "resources": [{"uid": "arn:aws:s3:::ok-bucket"}],
        }
        assert parse_prowler_ocsf([record]) == []

    @pytest.mark.parametrize(
        "status_code",
        ["MANUAL", "manual", "Manual", "FAIL", "MUTED", "PASSED", "PASS\u200b", "", "   ", None, 1],
    )
    def test_manual_and_non_pass_statuses_are_preserved(self, status_code: Any) -> None:
        record: dict[str, Any] = {
            "class_uid": 2003,
            "severity": "High",
            "metadata": {"event_code": "iam_root_hardware_mfa_enabled"},
            "resources": [{"uid": "arn:aws:iam::123456789012:root"}],
        }
        if status_code is not None:
            record["status_code"] = status_code

        findings = parse_prowler_ocsf([record])
        assert len(findings) == 1
        assert findings[0].rule_id == "iam_root_hardware_mfa_enabled"
        if isinstance(status_code, str) and status_code.strip():
            assert findings[0].metadata["status_code"] == status_code.strip()
        else:
            assert "status_code" not in findings[0].metadata

    def test_mixed_batch_drops_only_pass_and_keeps_manual_and_fail(self, tmp_path: Path) -> None:
        payload = [
            {
                "class_uid": 2003,
                "status_code": "PASS",
                "severity": "High",
                "metadata": {"event_code": "check_pass"},
                "resources": [{"uid": "arn:aws:s3:::pass"}],
            },
            {
                "class_uid": 2003,
                "status_code": "MANUAL",
                "severity": "Medium",
                "status_detail": "Requires manual auditor verification",
                "metadata": {"event_code": "check_manual"},
                "resources": [{"uid": "arn:aws:s3:::manual"}],
            },
            {
                "class_uid": 2003,
                "status_code": "FAIL",
                "severity": "Critical",
                "metadata": {"event_code": "check_fail"},
                "resources": [{"uid": "arn:aws:s3:::fail"}],
            },
        ]
        path = _write_json(tmp_path, "mixed_prowler.json", payload)
        findings = load_findings([path])
        assert [f.rule_id for f in findings] == ["check_fail", "check_manual"]
        assert findings[1].metadata["status_code"] == "MANUAL"

    def test_compliance_status_pass_without_top_level_status_code_is_fail_closed(self) -> None:
        record = {
            "class_uid": 2003,
            "severity": "High",
            "metadata": {"event_code": "s3_check"},
            "compliance": {"status": "PASS"},
            "resources": [{"uid": "arn:aws:s3:::b1"}],
        }
        findings = parse_prowler_ocsf([record])
        assert len(findings) == 1


class TestMissingAndMalformedFields:
    """Resilience and silent-data-loss checks when fields are missing or corrupted."""

    def test_prowler_minimal_record_uses_safe_defaults(self) -> None:
        findings = parse_prowler_ocsf({"class_uid": 2003})
        assert len(findings) == 1
        f = findings[0]
        assert f.tool == "prowler"
        assert f.rule_id == "prowler-finding"
        assert f.severity is Severity.MEDIUM
        assert f.resource_id is None
        assert f.message == "prowler-finding"

    def test_prowler_corrupted_nested_types_do_not_crash(self) -> None:
        payload: list[Any] = [
            None,
            42,
            "not-an-object",
            {
                "class_uid": 2003,
                "metadata": {"product": "not-a-dict", "event_code": 999},
                "finding_info": ["not", "a", "dict"],
                "compliance": "not-a-dict",
                "resources": [None, "bad", {}, {"uid": "   "}, {"name": "fallback-bucket"}],
                "cloud": 12345,
                "status_detail": ["list-not-str"],
            },
        ]
        assert detect_format(payload) is IngestFormat.PROWLER_OCSF
        findings = parse_prowler_ocsf(payload)
        assert len(findings) == 1
        assert findings[0].resource_id == "fallback-bucket"
        assert findings[0].tool == "prowler"
        assert findings[0].rule_id == "prowler-finding"

    def test_prowler_non_container_payload_raises(self) -> None:
        with pytest.raises(IngestError):
            parse_prowler_ocsf("raw-string")

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-1: parse_prowler_ocsf ignores top-level 'message' field "
            "(used in examples/prowler.ocsf.json), falling back to rule_id when "
            "status_detail and finding_info are absent."
        ),
    )
    def test_prowler_top_level_message_is_used_when_status_detail_missing(self) -> None:
        record = {
            "class_uid": 2002,
            "status_code": "FAIL",
            "severity": "High",
            "message": "IAM user ops-bot has console access enabled without MFA.",
            "metadata": {"event_code": "iam_user_mfa_enabled_console_access"},
            "resources": [{"uid": "arn:aws:iam::123456789012:user/ops-bot"}],
        }
        findings = parse_prowler_ocsf([record])
        assert findings[0].message == record["message"]

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-2: Two distinct Prowler OCSF FAIL findings missing both "
            "resources and finding_info.uid collapse to an identical empty-anchor fingerprint "
            "and load_findings silently drops one finding."
        ),
    )
    def test_prowler_missing_resource_and_uid_does_not_silently_drop_findings(
        self, tmp_path: Path
    ) -> None:
        payload = [
            {
                "class_uid": 2003,
                "status_code": "FAIL",
                "severity": "High",
                "status_detail": "Root MFA disabled in account 111111111111",
                "metadata": {"event_code": "iam_root_mfa_enabled"},
                "cloud": {"provider": "AWS", "region": "us-east-1"},
            },
            {
                "class_uid": 2003,
                "status_code": "FAIL",
                "severity": "High",
                "status_detail": "Root MFA disabled in account 222222222222",
                "metadata": {"event_code": "iam_root_mfa_enabled"},
                "cloud": {"provider": "AWS", "region": "eu-west-1"},
            },
        ]
        path = _write_json(tmp_path, "prowler_no_res.json", payload)
        findings = load_findings([path])
        assert len(findings) == 2

    def test_custodian_malformed_wrappers_and_empty_resources(self) -> None:
        assert parse_cloud_custodian({"policy": "empty-pol", "resources": []}) == []

        multi = {
            "policies": [
                "not-a-dict",
                {"name": "bad-res", "resources": "not-a-list"},
                {"resources": [None, 123, {"Arn": "arn:aws:s3:::b1"}]},
            ]
        }
        findings = parse_cloud_custodian(multi)
        assert len(findings) == 1
        assert findings[0].rule_id == "cloud-custodian-policy"
        assert findings[0].resource_id == "arn:aws:s3:::b1"

    def test_custodian_bare_list_with_empty_arn_and_unrecognized_array(self) -> None:
        bare_empty_arn = [{"Arn": "   "}]
        assert detect_format(bare_empty_arn) is IngestFormat.CLOUD_CUSTODIAN
        findings = parse_cloud_custodian(bare_empty_arn)
        assert len(findings) == 1
        assert findings[0].resource_id is None
        assert "'unknown'" in findings[0].message

        with pytest.raises(IngestError, match="Unsupported JSON array"):
            detect_format([{"CustomKeyOnly": "abc"}])

        with pytest.raises(IngestError, match="Unsupported JSON object"):
            detect_format({"resources": [{"Arn": "arn:aws:s3:::orphan"}]})

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-3: _extract_custodian_resource_id rejects integer 'id'/'Id' "
            "values via _non_empty_str, leaving resource_id=None and causing load_findings "
            "to silently drop distinct resources via empty-anchor fingerprint collision."
        ),
    )
    def test_custodian_integer_resource_ids_do_not_collide_and_drop(self, tmp_path: Path) -> None:
        payload = {
            "policy": {"name": "gcp-open-firewall", "severity": "high"},
            "resources": [
                {"id": 100001, "c7n:MatchedFilters": ["allowed"]},
                {"id": 100002, "c7n:MatchedFilters": ["allowed"]},
            ],
        }
        path = _write_json(tmp_path, "custodian_int_ids.json", payload)
        findings = load_findings([path])
        assert len(findings) == 2
        assert {f.resource_id for f in findings} == {"100001", "100002"}

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-4: detect_format checks _is_ocsf_record before Custodian "
            "policy/resources checks, misclassifying a wrapped Custodian export that "
            "contains an OCSF-named field (e.g. severity_id) as PROWLER_OCSF."
        ),
    )
    def test_custodian_wrapped_export_with_severity_id_not_misdetected_as_ocsf(self) -> None:
        payload = {
            "policy": {"name": "ec2-open-ssh", "severity": "high"},
            "severity_id": 4,
            "resources": [{"GroupId": "sg-12345"}, {"GroupId": "sg-67890"}],
        }
        assert detect_format(payload) is IngestFormat.CLOUD_CUSTODIAN


class TestUnknownAndAdversarialSeverity:
    """Unknown, empty, NaN, stringified-int, bool, and nested severity edge cases."""

    @pytest.mark.parametrize(
        ("field", "raw_value", "expected"),
        [
            ("severity", "catastrophic", Severity.MEDIUM),
            ("severity", "P0", Severity.MEDIUM),
            ("severity", "Other", Severity.MEDIUM),
            ("severity", True, Severity.MEDIUM),
            ("severity", ["high"], Severity.MEDIUM),
            ("severity_id", 99, Severity.MEDIUM),
            ("severity_id", -1, Severity.MEDIUM),
            ("severity_id", True, Severity.MEDIUM),
        ],
    )
    def test_prowler_unknown_severity_falls_back_to_medium(
        self, field: str, raw_value: Any, expected: Severity
    ) -> None:
        record = {
            "class_uid": 2003,
            "status_code": "FAIL",
            field: raw_value,
            "metadata": {"event_code": "test_rule"},
            "resources": [{"uid": "arn:aws:s3:::b1"}],
        }
        findings = parse_prowler_ocsf([record])
        assert findings[0].severity is expected

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-5: Empty string severity='' is not None, so parse_prowler_ocsf "
            "short-circuits and ignores severity_id=5 (CRITICAL), downgrading to MEDIUM."
        ),
    )
    def test_prowler_empty_severity_string_does_not_shadow_severity_id(self) -> None:
        record = {
            "class_uid": 2003,
            "status_code": "FAIL",
            "severity": "",
            "severity_id": 5,
            "metadata": {"event_code": "s3_bucket_public_access"},
            "resources": [{"uid": "arn:aws:s3:::public"}],
        }
        findings = parse_prowler_ocsf([record])
        assert findings[0].severity is Severity.CRITICAL

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-6: Stringified OCSF severity_id='5' is parsed as CVSS float 5.0 "
            "instead of OCSF severity_id 5, silently downgrading CRITICAL to MEDIUM."
        ),
    )
    def test_prowler_stringified_severity_id_not_downgraded_via_cvss(self) -> None:
        record = {
            "class_uid": 2003,
            "status_code": "FAIL",
            "severity_id": "5",
            "metadata": {"event_code": "iam_root_mfa_enabled"},
            "resources": [{"uid": "arn:aws:iam::123456789012:root"}],
        }
        findings = parse_prowler_ocsf([record])
        assert findings[0].severity is Severity.CRITICAL

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-7: 'NaN' parses via float('nan') and falls through "
            "_severity_from_cvss to Severity.INFO instead of falling back to Severity.MEDIUM."
        ),
    )
    def test_nan_severity_string_does_not_downgrade_to_info(self) -> None:
        record = {
            "class_uid": 2003,
            "status_code": "FAIL",
            "severity": "NaN",
            "metadata": {"event_code": "s3_bucket_public_access"},
            "resources": [{"uid": "arn:aws:s3:::b1"}],
        }
        findings = parse_prowler_ocsf([record])
        assert findings[0].severity is Severity.MEDIUM

    def test_custodian_unknown_item_severity_falls_back_to_policy_severity(self) -> None:
        payload = {
            "policy": {"name": "s3-public", "severity": "high"},
            "resources": [{"Arn": "arn:aws:s3:::b1", "severity": "unrecognized-level"}],
        }
        findings = parse_cloud_custodian(payload)
        assert findings[0].severity is Severity.HIGH

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-8: _parse_custodian_group uses truthiness check `if item_sev:` "
            "so explicit numeric severity=0 (INFO) is ignored and overwritten by policy_severity."
        ),
    )
    def test_custodian_falsy_zero_item_severity_is_respected(self) -> None:
        payload = {
            "policy": {"name": "s3-public", "severity": "high"},
            "resources": [{"Arn": "arn:aws:s3:::b1", "severity": 0}],
        }
        findings = parse_cloud_custodian(payload)
        assert findings[0].severity is Severity.INFO

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM-FINDING-9: parse_cloud_custodian multi-policy wrapper ('policies' list) "
            "ignores entry['metadata']['severity'] (unlike single-policy wrapper), silently "
            "downgrading CRITICAL policies to MEDIUM."
        ),
    )
    def test_custodian_multi_policy_wrapper_honors_metadata_severity(self) -> None:
        payload = {
            "policies": [
                {
                    "name": "s3-public-buckets",
                    "metadata": {"severity": "critical"},
                    "resources": [{"BucketName": "open-bucket"}],
                }
            ]
        }
        findings = parse_cloud_custodian(payload)
        assert findings[0].severity is Severity.CRITICAL
