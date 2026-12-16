"""Adversarial red-team tests for waiverctl ingest fingerprinting invariants.

Covers:
- Path traversal (../, percent-encoded traversal, leading/double slashes)
- Windows backslashes vs POSIX paths and file:// URI edge cases
- Line-shift drift resistance vs multi-occurrence collapse
- Duplicate finding deduplication, order independence, and hash preimage collisions
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from waiverctl.ingest import (
    compute_fingerprint,
    load_findings,
    normalize_posix_path,
)


def _sarif_doc(
    results: list[dict[str, Any]],
    *,
    tool_name: str = "Checkov",
) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool_name}},
                "results": results,
            }
        ],
    }


def _sarif_result(
    *,
    rule_id: str = "CKV_AWS_19",
    uri: str | None = "infra/s3.tf",
    start_line: int | None = 12,
    resource_id: str | None = None,
    partial_fp: dict[str, str] | None = None,
    level: str = "error",
    message: str = "S3 bucket lacks encryption",
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
    }
    if partial_fp is not None:
        result["partialFingerprints"] = partial_fp

    loc: dict[str, Any] = {}
    if uri is not None or start_line is not None:
        phys: dict[str, Any] = {}
        if uri is not None:
            phys["artifactLocation"] = {"uri": uri}
        if start_line is not None:
            phys["region"] = {"startLine": start_line}
        loc["physicalLocation"] = phys
    if resource_id is not None:
        loc["logicalLocations"] = [{"fullyQualifiedName": resource_id}]
    if loc:
        result["locations"] = [loc]
    return result


class TestPathTraversalAndNormalization:
    """Red-team path traversal, URI decoding, and slash canonicalization."""

    def test_internal_dotdot_collapses_to_canonical_fingerprint(self) -> None:
        fp_clean = compute_fingerprint("checkov", "CKV_AWS_19", file_path="infra/s3.tf")
        fp_dotdot = compute_fingerprint(
            "checkov", "CKV_AWS_19", file_path="infra/nested/../s3.tf"
        )
        fp_mixed = compute_fingerprint(
            "checkov", "CKV_AWS_19", file_path=r".\infra\a\b\..\..\s3.tf"
        )
        assert fp_clean == fp_dotdot == fp_mixed

    @pytest.mark.parametrize(
        "traversal_path",
        [
            "../etc/passwd",
            "infra/../../etc/passwd",
            r"infra\..\..\secrets.tf",
            "file://%2e%2e/etc/passwd",
            "..",
        ],
    )
    def test_escaping_path_traversal_must_not_survive_normalization(
        self, traversal_path: str
    ) -> None:
        """INVARIANT: Repo-escaping '..' segments must be rejected or neutralized."""
        normalized = normalize_posix_path(traversal_path)
        assert normalized is None or ".." not in normalized.split("/"), (
            f"Path traversal escaped normalization: {traversal_path!r} -> {normalized!r}"
        )

    def test_sarif_relative_uri_percent_encoding_parity(self) -> None:
        """INVARIANT: RFC 3986 percent-encoded SARIF relative URIs match decoded paths."""
        fp_raw = compute_fingerprint("semgrep", "py.sqli", file_path="infra/my file.tf")
        fp_uri = compute_fingerprint("semgrep", "py.sqli", file_path="file://infra/my%20file.tf")
        fp_rel_encoded = compute_fingerprint("semgrep", "py.sqli", file_path="infra/my%20file.tf")
        assert fp_raw == fp_uri == fp_rel_encoded, (
            "Percent-encoded relative SARIF URI drifted from file:// and decoded path: "
            f"{normalize_posix_path('infra/my%20file.tf')!r}"
        )

    def test_leading_slash_and_posix_double_slash_parity(self) -> None:
        """INVARIANT: Leading '/', '//', '///', and 'file:///' do not split fingerprints."""
        variants = [
            "infra/s3.tf",
            "/infra/s3.tf",
            "//infra/s3.tf",
            "///infra/s3.tf",
            "file:///infra/s3.tf",
            r"\infra\s3.tf",
            r"\\infra\s3.tf",
        ]
        fps = {v: compute_fingerprint("checkov", "CKV_AWS_19", file_path=v) for v in variants}
        assert len(set(fps.values())) == 1, (
            "Slash-prefix variants produced distinct fingerprints: "
            f"{ {v: normalize_posix_path(v) for v in variants} }"
        )


class TestWindowsVsPosixPaths:
    """Red-team cross-OS Windows backslash and drive-letter URI normalization."""

    def test_windows_backslashes_and_dot_prefix_match_posix(self) -> None:
        variants = [
            "infra/terraform/main.tf",
            r"infra\terraform\main.tf",
            r".\infra\terraform\main.tf",
            "./infra//terraform/main.tf",
            "file://infra/terraform/main.tf",
            "FILE://infra/terraform/main.tf",
        ]
        fps = {compute_fingerprint("trivy", "AVD-AWS-0086", file_path=v) for v in variants}
        assert len(fps) == 1

    def test_windows_file_uri_with_backslash_after_drive_letter(self) -> None:
        """INVARIANT: file:///C:\\repo\\main.tf must match file:///C:/repo/main.tf and C:\\repo\\main.tf."""
        p_win = normalize_posix_path(r"C:\repo\infra\main.tf")
        p_uri_slash = normalize_posix_path("file:///C:/repo/infra/main.tf")
        p_uri_backslash = normalize_posix_path(r"file:///C:\repo\infra\main.tf")
        assert p_win == p_uri_slash == p_uri_backslash, (
            f"Windows file:// URI backslash bug: win={p_win!r}, "
            f"uri_slash={p_uri_slash!r}, uri_backslash={p_uri_backslash!r}"
        )

    def test_windows_drive_letter_case_invariance(self) -> None:
        """INVARIANT: Windows drive letters C: and c: must produce identical fingerprints."""
        fp_upper = compute_fingerprint("checkov", "CKV_AWS_19", file_path=r"C:\repo\main.tf")
        fp_lower = compute_fingerprint("checkov", "CKV_AWS_19", file_path=r"c:\repo\main.tf")
        assert fp_upper == fp_lower, (
            f"Drive-letter case drift: {normalize_posix_path(r'C:\repo\main.tf')!r} "
            f"vs {normalize_posix_path(r'c:\repo\main.tf')!r}"
        )


class TestLineShiftsAndMultiOccurrence:
    """Red-team line-shift drift resistance vs silent collapse of distinct findings."""

    def test_line_shift_preserves_fingerprint_and_deduplicates(self, tmp_path: Path) -> None:
        v1 = tmp_path / "v1.sarif.json"
        v2 = tmp_path / "v2.sarif.json"
        v1.write_text(
            json.dumps(_sarif_doc([_sarif_result(uri=r"infra\s3.tf", start_line=10)])),
            encoding="utf-8",
        )
        v2.write_text(
            json.dumps(_sarif_doc([_sarif_result(uri="./infra/s3.tf", start_line=250)])),
            encoding="utf-8",
        )

        f1 = load_findings([v1])[0]
        f2 = load_findings([v2])[0]
        assert f1.fingerprint == f2.fingerprint
        assert len(load_findings([v1, v2])) == 1

    def test_resource_id_anchor_survives_file_relocation_and_line_shift(
        self, tmp_path: Path
    ) -> None:
        v1 = tmp_path / "v1.sarif.json"
        v2 = tmp_path / "v2.sarif.json"
        v1.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(
                            uri="infra/s3.tf",
                            start_line=12,
                            resource_id="aws_s3_bucket.analytics",
                        )
                    ]
                )
            ),
            encoding="utf-8",
        )
        v2.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(
                            uri="modules/storage/s3.tf",
                            start_line=99,
                            resource_id="aws_s3_bucket.analytics",
                        )
                    ]
                )
            ),
            encoding="utf-8",
        )
        assert load_findings([v1])[0].fingerprint == load_findings([v2])[0].fingerprint

    def test_distinct_findings_same_file_same_rule_must_not_silently_collapse(
        self, tmp_path: Path
    ) -> None:
        """INVARIANT: Two distinct vulnerabilities in the same file (no resource_id/partial_fp)
        must not silently collapse into one finding and drop the second vulnerability."""
        report = tmp_path / "same_file_two_vulns.sarif.json"
        report.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(
                            rule_id="python.sqli",
                            uri="app/db.py",
                            start_line=10,
                            message="SQL injection in get_user()",
                        ),
                        _sarif_result(
                            rule_id="python.sqli",
                            uri="app/db.py",
                            start_line=90,
                            message="SQL injection in delete_order()",
                        ),
                    ],
                    tool_name="Semgrep",
                )
            ),
            encoding="utf-8",
        )
        findings = load_findings([report])
        assert len(findings) == 2, (
            f"Silent finding drop: 2 distinct same-file findings collapsed to {len(findings)} "
            f"(fp={findings[0].fingerprint})"
        )


class TestCollisionsAndDuplicateFindings:
    """Red-team hash preimage collisions, anchorless collapse, and dedup determinism."""

    def test_pipe_delimiter_injection_must_not_collide(self) -> None:
        """INVARIANT: Distinct (tool, rule_id, anchor) tuples must not share a SHA-256 preimage."""
        fp_rule_pipe = compute_fingerprint("checkov", "RULE|a", file_path="b")
        fp_path_pipe = compute_fingerprint("checkov", "RULE", file_path="a|b")
        assert fp_rule_pipe != fp_path_pipe, (
            "Pipe delimiter injection caused exact SHA-256 fingerprint collision between "
            "('checkov', 'RULE|a', 'b') and ('checkov', 'RULE', 'a|b')"
        )

        fp_tool_pipe = compute_fingerprint("custom|x", "y", file_path="z")
        fp_rule_pipe2 = compute_fingerprint("custom", "x|y", file_path="z")
        assert fp_tool_pipe != fp_rule_pipe2, (
            "Pipe delimiter injection caused exact SHA-256 fingerprint collision across tool/rule"
        )

    def test_anchor_type_confusion_must_not_collide(self) -> None:
        """INVARIANT: resource_id, partial_fingerprint, and file_path anchors must be domain-separated."""
        fp_res = compute_fingerprint("checkov", "CKV_AWS_19", resource_id="infra/s3.tf")
        fp_pfp = compute_fingerprint("checkov", "CKV_AWS_19", partial_fingerprint="infra/s3.tf")
        fp_path = compute_fingerprint("checkov", "CKV_AWS_19", file_path="infra/s3.tf")
        assert len({fp_res, fp_pfp, fp_path}) == 3, (
            "Anchor-type confusion: resource_id, partial_fingerprint, and file_path "
            "produced identical fingerprints for the same string"
        )

    def test_anchorless_findings_must_not_collapse(self, tmp_path: Path) -> None:
        """INVARIANT: Distinct findings lacking resource_id/partial_fp/valid file_path
        must not all collide on an empty anchor."""
        report = tmp_path / "anchorless.sarif.json"
        report.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(uri=".", start_line=None, message="Unanchored issue A"),
                        _sarif_result(uri=None, start_line=None, message="Unanchored issue B"),
                    ]
                )
            ),
            encoding="utf-8",
        )
        findings = load_findings([report])
        assert len(findings) == 2, (
            f"Anchorless findings collapsed into {len(findings)} record via empty anchor"
        )

    def test_duplicate_findings_retain_higher_severity_regardless_of_order(
        self, tmp_path: Path
    ) -> None:
        low_file = tmp_path / "low.sarif.json"
        high_file = tmp_path / "high.sarif.json"
        low_file.write_text(
            json.dumps(
                _sarif_doc(
                    [_sarif_result(level="note", start_line=10, resource_id="aws_s3_bucket.a")]
                )
            ),
            encoding="utf-8",
        )
        high_file.write_text(
            json.dumps(
                _sarif_doc(
                    [_sarif_result(level="error", start_line=10, resource_id="aws_s3_bucket.a")]
                )
            ),
            encoding="utf-8",
        )
        ab = load_findings([low_file, high_file])
        ba = load_findings([high_file, low_file])
        assert len(ab) == len(ba) == 1
        assert ab[0].severity == ba[0].severity
        assert ab[0].severity.value == "high"

    def test_duplicate_equal_richness_tie_must_be_order_independent(
        self, tmp_path: Path
    ) -> None:
        """INVARIANT: load_findings([a, b]) and load_findings([b, a]) must return identical
        FindingIR fields even when duplicates tie on _richness_key, finding_id, and message."""
        scan_a = tmp_path / "a.sarif.json"
        scan_b = tmp_path / "b.sarif.json"
        scan_a.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(
                            uri="infra/a.tf",
                            start_line=10,
                            resource_id="aws_s3_bucket.shared",
                            message="Duplicate finding",
                        )
                    ]
                )
            ),
            encoding="utf-8",
        )
        scan_b.write_text(
            json.dumps(
                _sarif_doc(
                    [
                        _sarif_result(
                            uri="infra/b.tf",
                            start_line=95,
                            resource_id="aws_s3_bucket.shared",
                            message="Duplicate finding",
                        )
                    ]
                )
            ),
            encoding="utf-8",
        )

        forward = load_findings([scan_a, scan_b])[0]
        reverse = load_findings([scan_b, scan_a])[0]
        assert (forward.file_path, forward.start_line) == (
            reverse.file_path,
            reverse.start_line,
        ), (
            "Order-dependent deduplication tie-break: "
            f"forward={(forward.file_path, forward.start_line)} vs "
            f"reverse={(reverse.file_path, reverse.start_line)}"
        )
