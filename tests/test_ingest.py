"""Unit tests for waiverctl.crosswalk and waiverctl.ingest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from waiverctl.crosswalk import map_controls, normalize_tool_name
from waiverctl.ingest import (
    IngestError,
    IngestFormat,
    compute_fingerprint,
    detect_format,
    load_findings,
    normalize_posix_path,
)
from waiverctl.models import Severity


class TestCrosswalk:
    """Tests for scanner-rule to compliance-control mapping."""

    @pytest.mark.parametrize(
        ("tool", "rule_id", "expected_prefixes"),
        [
            ("checkov", "CKV_AWS_19", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("Checkov", "CKV_AWS_20", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("trivy", "AVD-AWS-0086", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("trivy", "CVE-2024-3094", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("trivy", "GHSA-abc1-def2-ghi3", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            (
                "semgrep",
                "python.lang.security.audit.formatted-sql-query-sqli",
                ("SOC2-", "ISO27001-", "NIST-", "DORA-"),
            ),
            ("cfn-lint", "E3001", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("cfn_lint", "W3099", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("prowler", "s3_bucket_public_access", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("prowler", "iam_root_mfa_enabled", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("cloud-custodian", "s3-public-buckets", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
            ("c7n", "ec2-open-ssh", ("SOC2-", "ISO27001-", "NIST-", "DORA-")),
        ],
    )
    def test_maps_all_four_frameworks(
        self,
        tool: str,
        rule_id: str,
        expected_prefixes: tuple[str, ...],
    ) -> None:
        controls = map_controls(tool, rule_id)
        assert controls, f"Expected controls for ({tool}, {rule_id})"
        assert list(controls) == sorted(set(controls))
        for prefix in expected_prefixes:
            assert any(c.startswith(prefix) for c in controls), (
                f"Missing {prefix}* in {controls} for ({tool}, {rule_id})"
            )

    def test_tool_alias_normalization(self) -> None:
        assert normalize_tool_name("Bridgecrew") == "checkov"
        assert normalize_tool_name("cfn_lint") == "cfn-lint"
        assert normalize_tool_name("Prowler-OCSF") == "prowler"
        assert normalize_tool_name("Cloud Custodian") == "cloud-custodian"
        assert normalize_tool_name("cloud  custodian") == "cloud-custodian"
        assert normalize_tool_name("cloud\tcustodian") == "cloud-custodian"
        assert normalize_tool_name("c7n") == "cloud-custodian"
        assert normalize_tool_name("semgrepper") == "semgrepper"

    def test_unknown_and_empty_rules(self) -> None:
        assert map_controls("checkov", "   ") == ()
        assert map_controls("custom-scanner", "UNMAPPED_OPAQUE_42") == ()
        assert map_controls("eslint", "E1019") == ()
        assert map_controls("cfn-lint", "E\u0661\u0662\u0663\u0664") == ()
        assert map_controls("trivy", "CVE-") == ()
        assert map_controls("trivy", "GHSA-") == ()
        assert map_controls("trivy", "CKV_SECRET_") == ()
        assert map_controls("custom-linter", "oracle-catalog-miami-medieval-10.0.0.0") == ()

    def test_secret_prefix_and_keyword_fallback(self) -> None:
        secret_controls = map_controls("checkov", "CKV_SECRET_6")
        assert "NIST-IA-5" in secret_controls
        assert "ISO27001-A.5.17" in secret_controls

        custom_log_controls = map_controls("custom", "ensure-cloudtrail-logging")
        assert "SOC2-CC7.2" in custom_log_controls
        assert "DORA-Art.10" in custom_log_controls


class TestPathAndFingerprint:
    """Tests for POSIX path normalization and drift-resistant fingerprinting."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (r"infra\terraform\main.tf", "infra/terraform/main.tf"),
            ("./infra//terraform/../terraform/main.tf", "infra/terraform/main.tf"),
            ("file://infra/main.tf", "infra/main.tf"),
            ("file:///C:/repo/infra/main.tf", "C:/repo/infra/main.tf"),
            (r"file:///C:\repo\infra\main.tf", "C:/repo/infra/main.tf"),
            (r"c:\repo\infra\main.tf", "C:/repo/infra/main.tf"),
            ("file:///etc/nginx/nginx.conf", "etc/nginx/nginx.conf"),
            ("//infra/s3.tf", "infra/s3.tf"),
            ("infra/my%20file.tf", "infra/my file.tf"),
            ("../etc/passwd", None),
            ("infra/../../etc/passwd", None),
            ("file://%2e%2e/etc/passwd", None),
            ("   ", None),
            (".", None),
            (None, None),
        ],
    )
    def test_normalize_posix_path(self, raw: str | None, expected: str | None) -> None:
        assert normalize_posix_path(raw) == expected

    def test_fingerprint_formula_and_precedence(self) -> None:
        def _expected_fp(*parts: str) -> str:
            encoded = b"".join(
                f"{len(p.encode('utf-8'))}:".encode("ascii") + p.encode("utf-8") + b"\x00"
                for p in parts
            )
            return hashlib.sha256(encoded).hexdigest()

        fp_res = compute_fingerprint(
            "Checkov",
            "CKV_AWS_20",
            resource_id="aws_s3_bucket.public_logs",
            partial_fingerprint="hash123",
            file_path=r"infra\s3.tf",
        )
        expected_res = _expected_fp(
            "waiverctl-fp-v2",
            "checkov",
            "CKV_AWS_20",
            "resource_id",
            "aws_s3_bucket.public_logs",
        )
        assert fp_res == expected_res

        fp_partial = compute_fingerprint(
            "semgrep",
            "python.sqli",
            partial_fingerprint="pfp-abc",
            file_path="app/db.py",
        )
        expected_partial = _expected_fp(
            "waiverctl-fp-v2",
            "semgrep",
            "python.sqli",
            "partial_fingerprint",
            "pfp-abc",
        )
        assert fp_partial == expected_partial

        fp_win = compute_fingerprint("trivy", "AVD-AWS-0086", file_path=r".\infra\s3.tf")
        fp_posix = compute_fingerprint("trivy", "AVD-AWS-0086", file_path="infra/s3.tf")
        expected_path = _expected_fp(
            "waiverctl-fp-v2",
            "trivy",
            "AVD-AWS-0086",
            "file_path",
            "infra/s3.tf",
        )
        assert fp_win == fp_posix == expected_path

        assert compute_fingerprint("checkov", "RULE|a", file_path="b") != compute_fingerprint(
            "checkov", "RULE", file_path="a|b"
        )
        assert len(
            {
                compute_fingerprint("checkov", "CKV_AWS_19", resource_id="infra/s3.tf"),
                compute_fingerprint("checkov", "CKV_AWS_19", partial_fingerprint="infra/s3.tf"),
                compute_fingerprint("checkov", "CKV_AWS_19", file_path="infra/s3.tf"),
            }
        ) == 3


def _sample_checkov_sarif(*, start_line: int = 12, uri: str = r"infra\s3.tf") -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Checkov",
                        "rules": [
                            {
                                "id": "CKV_AWS_19",
                                "shortDescription": {"text": "Ensure S3 bucket encryption"},
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CKV_AWS_19",
                        "level": "error",
                        "message": {"text": "S3 bucket lacks server-side encryption"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": start_line},
                                },
                                "logicalLocations": [
                                    {"fullyQualifiedName": "aws_s3_bucket.analytics"}
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _sample_trivy_sarif() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "rules": [
                            {
                                "id": "CVE-2024-3094",
                                "properties": {"security-severity": "9.8"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2024-3094",
                        "message": {"text": "Critical vulnerability in xz-utils"},
                        "partialFingerprints": {"primaryLocationLineHash": "xz-5.6.0-hash"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./Dockerfile"},
                                    "region": {"startLine": 4},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _sample_prowler_ocsf() -> list[dict[str, Any]]:
    return [
        {
            "class_uid": 2003,
            "class_name": "Compliance Finding",
            "status_code": "PASS",
            "severity": "High",
            "metadata": {
                "product": {"name": "Prowler"},
                "event_code": "s3_bucket_default_encryption",
            },
            "finding_info": {"uid": "prowler-pass-1", "title": "S3 encryption enabled"},
            "resources": [{"uid": "arn:aws:s3:::compliant-bucket"}],
        },
        {
            "class_uid": 2003,
            "class_name": "Compliance Finding",
            "status_code": "FAIL",
            "status_detail": "Bucket public-assets allows public read access.",
            "severity_id": 5,
            "metadata": {
                "product": {"name": "Prowler"},
                "event_code": "s3_bucket_public_access",
            },
            "finding_info": {
                "uid": "prowler-fail-1",
                "title": "Check if S3 buckets have public access",
            },
            "resources": [{"uid": "arn:aws:s3:::public-assets", "name": "public-assets"}],
            "cloud": {"provider": "AWS", "region": "us-east-1"},
        },
    ]


def _sample_custodian_wrapped() -> dict[str, Any]:
    return {
        "policy": {
            "name": "ec2-open-ssh",
            "description": "Security group allows SSH from 0.0.0.0/0",
            "severity": "high",
        },
        "resources": [
            {
                "GroupId": "sg-0123456789abcdef0",
                "GroupName": "legacy-bastion",
                "c7n:MatchedFilters": ["IpPermissions"],
            }
        ],
    }


class TestIngest:
    """End-to-end tests for format detection, parsing, and deduplication."""

    def test_detect_format(self) -> None:
        assert detect_format(_sample_checkov_sarif()) is IngestFormat.SARIF
        assert detect_format(_sample_prowler_ocsf()) is IngestFormat.PROWLER_OCSF
        assert detect_format(_sample_prowler_ocsf()[1]) is IngestFormat.PROWLER_OCSF
        assert detect_format(_sample_custodian_wrapped()) is IngestFormat.CLOUD_CUSTODIAN
        assert (
            detect_format([{"Arn": "arn:aws:s3:::b1", "c7n:MatchedFilters": ["acl"]}])
            is IngestFormat.CLOUD_CUSTODIAN
        )

    def test_load_findings_multi_scanner_and_order_independence(self, tmp_path: Path) -> None:
        sarif_checkov = tmp_path / "checkov.sarif.json"
        sarif_trivy = tmp_path / "trivy.sarif.json"
        prowler_file = tmp_path / "prowler.ocsf.json"
        custodian_file = tmp_path / "custodian.json"

        sarif_checkov.write_text(json.dumps(_sample_checkov_sarif()), encoding="utf-8")
        sarif_trivy.write_text(json.dumps(_sample_trivy_sarif()), encoding="utf-8")
        prowler_file.write_text(json.dumps(_sample_prowler_ocsf()), encoding="utf-8")
        custodian_file.write_text(json.dumps(_sample_custodian_wrapped()), encoding="utf-8")

        forward = load_findings([sarif_checkov, sarif_trivy, prowler_file, custodian_file])
        reverse = load_findings([custodian_file, prowler_file, sarif_trivy, sarif_checkov])

        # PASS finding from Prowler is excluded -> 4 actionable findings total.
        assert len(forward) == 4
        assert [f.fingerprint for f in forward] == [f.fingerprint for f in reverse]
        assert [f.finding_id for f in forward] == [f.finding_id for f in reverse]

        # Highest severity sorted first (CRITICAL before HIGH).
        assert forward[0].severity is Severity.CRITICAL
        assert forward[1].severity is Severity.CRITICAL

        by_tool = {f.tool: f for f in forward}
        assert set(by_tool) == {"checkov", "trivy", "prowler", "cloud-custodian"}

        assert by_tool["checkov"].file_path == "infra/s3.tf"
        assert by_tool["checkov"].start_line == 12
        assert by_tool["checkov"].resource_id == "aws_s3_bucket.analytics"
        assert "NIST-SC-28" in by_tool["checkov"].controls

        assert by_tool["trivy"].severity is Severity.CRITICAL
        assert by_tool["trivy"].file_path == "Dockerfile"
        assert "NIST-RA-5" in by_tool["trivy"].controls

        assert by_tool["prowler"].severity is Severity.CRITICAL
        assert by_tool["prowler"].resource_id == "arn:aws:s3:::public-assets"
        assert "SOC2-CC6.6" in by_tool["prowler"].controls

        assert by_tool["cloud-custodian"].severity is Severity.HIGH
        assert by_tool["cloud-custodian"].resource_id == "sg-0123456789abcdef0"
        assert "ISO27001-A.8.20" in by_tool["cloud-custodian"].controls

    def test_drift_resistant_deduplication_across_line_shifts(self, tmp_path: Path) -> None:
        scan_v1 = tmp_path / "v1.sarif.json"
        scan_v2 = tmp_path / "v2.sarif.json"
        scan_v1.write_text(
            json.dumps(_sample_checkov_sarif(start_line=12, uri=r"infra\s3.tf")),
            encoding="utf-8",
        )
        scan_v2.write_text(
            json.dumps(_sample_checkov_sarif(start_line=48, uri="./infra/s3.tf")),
            encoding="utf-8",
        )

        f1 = load_findings([scan_v1])[0]
        f2 = load_findings([scan_v2])[0]
        assert f1.fingerprint == f2.fingerprint

        combined = load_findings([scan_v1, scan_v2])
        assert len(combined) == 1

    def test_bare_custodian_list_and_multi_policy_wrapper(self, tmp_path: Path) -> None:
        bare = tmp_path / "s3-unencrypted-buckets.json"
        bare.write_text(
            json.dumps([{"Arn": "arn:aws:s3:::raw-data", "c7n:MatchedFilters": ["Encryption"]}]),
            encoding="utf-8",
        )
        multi = tmp_path / "multi.json"
        multi.write_text(
            json.dumps(
                {
                    "policies": [
                        {
                            "name": "s3-public-buckets",
                            "severity": "critical",
                            "resources": [{"BucketName": "open-bucket"}],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        findings = load_findings([bare, multi])
        assert len(findings) == 2
        by_rule = {f.rule_id: f for f in findings}
        assert by_rule["s3-unencrypted-buckets"].resource_id == "arn:aws:s3:::raw-data"
        assert "NIST-SC-28" in by_rule["s3-unencrypted-buckets"].controls
        assert by_rule["s3-public-buckets"].severity is Severity.CRITICAL
        assert by_rule["s3-public-buckets"].resource_id == "open-bucket"

    def test_empty_list_and_error_cases(self, tmp_path: Path) -> None:
        empty_file = tmp_path / "empty.json"
        empty_file.write_text("[]", encoding="utf-8")
        assert load_findings([empty_file]) == []

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(IngestError, match="Invalid JSON"):
            load_findings([bad_json])

        unknown_obj = tmp_path / "unknown.json"
        unknown_obj.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        with pytest.raises(IngestError, match="Unsupported JSON object"):
            load_findings([unknown_obj])

        with pytest.raises(IngestError, match="Failed to read"):
            load_findings([tmp_path / "does-not-exist.json"])
