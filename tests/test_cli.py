"""End-to-end tests for the waiverctl CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from waiverctl.cli import main
from waiverctl.crypto import verify_evidence_envelope
from waiverctl.export_oscal import validate_oscal_bundle

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples"


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "waiverctl 0.1.0" in captured.out


def test_no_args_returns_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([])
    assert code == 2
    captured = capsys.readouterr()
    assert "usage: waiverctl" in captured.err


def test_top_level_demo_compiles_all_artifacts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "demo-out"
    code = main(["--demo", "--out-dir", str(out_dir)])
    assert code == 0

    expected_files = [
        "gate-report.json",
        "checkov.waived.sarif.json",
        "trivy.waived.sarif.json",
        "oscal-assessment-results.json",
        "oscal-poam.json",
        "audit-register.json",
        "audit-register.md",
        "evidence-envelope.json",
    ]
    for name in expected_files:
        assert (out_dir / name).is_file(), f"Missing expected artifact: {name}"

    # Validate OSCAL 1.1.2 bundle schema compliance
    ar_doc = json.loads((out_dir / "oscal-assessment-results.json").read_text(encoding="utf-8"))
    poam_doc = json.loads((out_dir / "oscal-poam.json").read_text(encoding="utf-8"))
    validate_oscal_bundle({"assessment-results": ar_doc, "poam": poam_doc})

    # Verify SARIF suppression injection only for active waivers
    checkov_sarif = json.loads(
        (out_dir / "checkov.waived.sarif.json").read_text(encoding="utf-8")
    )
    results = checkov_sarif["runs"][0]["results"]
    by_rule = {r["ruleId"]: r for r in results}
    assert "suppressions" in by_rule["CKV_AWS_18"]
    assert "suppressions" not in by_rule["CKV_AWS_24"]  # EXC-2026-003 expired
    assert "suppressions" not in by_rule["CKV_AWS_145"]  # unwaived

    captured = capsys.readouterr()
    assert "waiverctl compile:" in captured.out


def test_gate_demo_fails_closed_on_unwaived_high_and_expired_waiver(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "gate-out"
    code = main(
        [
            "gate",
            "--demo",
            "--now",
            "2026-12-15T00:00:00Z",
            "--format",
            "json",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["total_findings"] == 8
    assert payload["suppressed_findings"] == 2
    assert len(payload["unwaived_findings"]) == 6
    assert (out_dir / "audit-register.md").is_file()


def test_gate_passes_when_blocking_findings_waived_and_signed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Generate Ed25519 keypair via CLI
    priv_key = tmp_path / "approver.pem"
    pub_key = tmp_path / "approver.pub.pem"
    keygen_code = main(
        ["sign", "--keygen", "--private-key", str(priv_key), "--public-key", str(pub_key)]
    )
    assert keygen_code == 0

    # 2. Sign examples/exceptions.yml via CLI
    sigs_path = tmp_path / "signatures.json"
    assert (
        main(
            [
                "sign",
                "--exceptions",
                str(EXAMPLES_DIR / "exceptions.yml"),
                "--private-key",
                str(priv_key),
                "--key-id",
                "test-ed25519",
                "--out",
                str(sigs_path),
            ]
        )
        == 0
    )

    # 3. Verify signatures via CLI
    capsys.readouterr()
    verify_code = main(
        [
            "sign",
            "--verify",
            "--exceptions",
            str(EXAMPLES_DIR / "exceptions.yml"),
            "--signatures",
            str(sigs_path),
        ]
    )
    assert verify_code == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["verified"] is True
    assert all(verify_out["results"].values())

    # 4. Run gate on trivy.sarif.json (HIGH CVE-2024-45337 is waived by EXC-2026-002;
    #    MEDIUM CVE-2024-45338 is non-blocking) with require_signature=true policy
    strict_policy = tmp_path / "strict-policy.yml"
    strict_policy.write_text(
        "\n".join(
            [
                "require_sod: true",
                "require_signature: true",
                "allowed_approvers:",
                "  - sec-lead@example.com",
                "  - grc-approver@example.com",
                "fail_on_severities:",
                "  - critical",
                "  - high",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "signed-artifacts"
    gate_code = main(
        [
            "gate",
            "--findings",
            str(EXAMPLES_DIR / "trivy.sarif.json"),
            "--exceptions",
            str(EXAMPLES_DIR / "exceptions.yml"),
            "--policy",
            str(strict_policy),
            "--signatures",
            str(sigs_path),
            "--signing-key",
            str(priv_key),
            "--key-id",
            "test-ed25519",
            "--now",
            "2026-12-15T00:00:00Z",
            "--out-dir",
            str(out_dir),
            "--format",
            "json",
        ]
    )
    assert gate_code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert report["suppressed_findings"] == 1

    # Verify DSSE evidence envelope signature with public key
    envelope = json.loads((out_dir / "evidence-envelope.json").read_text(encoding="utf-8"))
    assert verify_evidence_envelope(envelope, pub_key.read_bytes(), key_id="test-ed25519") is True


def test_compile_with_previous_report_continuity_diff(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    run1_dir = tmp_path / "run1"
    run2_dir = tmp_path / "run2"

    assert (
        main(
            [
                "compile",
                "--demo",
                "--now",
                "2026-12-15T00:00:00Z",
                "--out-dir",
                str(run1_dir),
                "--format",
                "json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Run 2 is after EXC-2026-002 expires (2027-01-05)
    assert (
        main(
            [
                "compile",
                "--demo",
                "--now",
                "2027-01-10T00:00:00Z",
                "--previous-report",
                str(run1_dir / "gate-report.json"),
                "--out-dir",
                str(run2_dir),
                "--format",
                "json",
            ]
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["gate_passed"] is False

    audit_json = json.loads((run2_dir / "audit-register.json").read_text(encoding="utf-8"))
    continuity = audit_json["continuity_window"]
    assert continuity is not None
    assert "EXC-2026-002" in continuity["newly_expired_exceptions"]


def test_diff_detects_risk_increasing_mutations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_yml = EXAMPLES_DIR / "exceptions.yml"
    head_yml = tmp_path / "head-exceptions.yml"
    # Extend EXC-2026-001 expiration date
    modified = base_yml.read_text(encoding="utf-8").replace(
        'expires_at: "2027-02-15T00:00:00Z"',
        'expires_at: "2027-03-01T00:00:00Z"',
    )
    head_yml.write_text(modified, encoding="utf-8")

    code = main(
        [
            "diff",
            "--base",
            str(base_yml),
            "--head",
            str(head_yml),
            "--format",
            "json",
            "--fail-on-risk-increase",
        ]
    )
    assert code == 1
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["requires_sod_review"] is True
    assert diff_out["risk_increasing_count"] == 1
    assert diff_out["mutations"][0]["kind"] == "extend_ttl"


def test_crosswalk_single_rule_and_demo(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["crosswalk", "--tool", "checkov", "--rule", "CKV_AWS_18", "--format", "json"])
    assert code == 0
    single = json.loads(capsys.readouterr().out)
    assert single["mappings"][0]["tool"] == "checkov"
    assert "SOC2-CC7.2" in single["mappings"][0]["controls"]

    demo_code = main(["crosswalk", "--demo", "--format", "json"])
    assert demo_code == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert len(demo_out["mappings"]) >= 6


def test_cli_error_returns_exit_code_2(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["gate", "--findings", "does-not-exist.sarif.json"])
    assert code == 2
    assert "waiverctl error:" in capsys.readouterr().err
