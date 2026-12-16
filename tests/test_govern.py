"""Tests for waiverctl governance, SoD, semantic diff, and cryptographic attestation."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from waiverctl.crypto import (
    ApprovalSignature,
    create_evidence_envelope,
    exception_digest,
    generate_ed25519_keypair,
    sign_exception,
    verify_evidence_envelope,
    verify_exception_signature,
)
from waiverctl.govern import (
    diff_exceptions,
    evaluate_gate,
    load_exceptions,
    load_policy,
    match_finding,
    match_glob,
)
from waiverctl.models import (
    DiffMutationKind,
    ExceptionEntry,
    ExceptionStatus,
    FindingIR,
    PolicyConfig,
    RenewalEntry,
    Severity,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _make_finding(
    *,
    finding_id: str = "f-1",
    tool: str = "checkov",
    rule_id: str = "CKV_AWS_20",
    severity: Severity = Severity.HIGH,
    fingerprint: str = "fp-001",
    file_path: str | None = "infra/main.tf",
    resource_id: str | None = "aws_s3_bucket.logs",
) -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        message="S3 bucket has public ACL",
        fingerprint=fingerprint,
        file_path=file_path,
        resource_id=resource_id,
    )


def _make_exception(
    *,
    exc_id: str = "EXC-001",
    rule_id: str = "CKV_AWS_20",
    requester: str = "alice@corp.io",
    approver: str | None = "sec-lead@corp.io",
    created_at: datetime = NOW - timedelta(days=5),
    expires_at: datetime = NOW + timedelta(days=20),
    justification: str = "Public static assets bucket behind CloudFront",
    tool: str | None = "checkov",
    fingerprint: str | None = "fp-001",
    file_path: str | None = "infra/main.tf",
    resource_id: str | None = None,
    path_glob: str | None = None,
    max_matches: int = 1,
    severity: Severity | None = Severity.HIGH,
    compensating_control: str = "CloudFront OAC + WAF rate limiting",
    ticket: str = "SEC-1042",
    renewals: tuple[RenewalEntry, ...] = (),
    signature_ref: str | None = None,
) -> ExceptionEntry:
    return ExceptionEntry(
        id=exc_id,
        rule_id=rule_id,
        requester=requester,
        approver=approver,
        created_at=created_at,
        expires_at=expires_at,
        justification=justification,
        tool=tool,
        fingerprint=fingerprint,
        file_path=file_path,
        resource_id=resource_id,
        path_glob=path_glob,
        max_matches=max_matches,
        severity=severity,
        compensating_control=compensating_control,
        ticket=ticket,
        renewals=renewals,
        signature_ref=signature_ref,
    )


# ---------------------------------------------------------------------------
# crypto.py tests
# ---------------------------------------------------------------------------


def test_exception_digest_deterministic_and_sensitive() -> None:
    exc_a = _make_exception(file_path="infra\\main.tf")
    exc_b = _make_exception(file_path="infra/main.tf")
    assert exception_digest(exc_a) == exception_digest(exc_b)
    assert len(exception_digest(exc_a)) == 64

    # Any security-relevant mutation must alter the canonical digest.
    assert exception_digest(exc_a) != exception_digest(_make_exception(rule_id="CKV_AWS_21"))
    assert exception_digest(exc_a) != exception_digest(_make_exception(max_matches=2))
    assert exception_digest(exc_a) != exception_digest(
        _make_exception(expires_at=NOW + timedelta(days=21))
    )
    assert exception_digest(exc_a) != exception_digest(_make_exception(approver="other@corp.io"))


def test_ed25519_sign_and_verify_exception() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    _, other_pub = generate_ed25519_keypair()
    exc = _make_exception()

    sig = sign_exception(exc, priv_pem)
    assert verify_exception_signature(exc, sig, pub_pem) is True
    assert verify_exception_signature(exc, sig, other_pub) is False
    assert verify_exception_signature(exc, "not-valid-b64!!!", pub_pem) is False

    # Tampering with bound fields invalidates detached approval signature.
    tampered_exp = _make_exception(expires_at=NOW + timedelta(days=25))
    assert verify_exception_signature(tampered_exp, sig, pub_pem) is False

    tampered_scope = _make_exception(max_matches=5)
    assert verify_exception_signature(tampered_scope, sig, pub_pem) is False

    tampered_approver = _make_exception(approver="evil@corp.io")
    assert verify_exception_signature(tampered_approver, sig, pub_pem) is False

    unsigned_exc = _make_exception(approver=None)
    with pytest.raises(ValueError, match="approver"):
        sign_exception(unsigned_exc, priv_pem)
    assert verify_exception_signature(unsigned_exc, sig, pub_pem) is False


def test_create_and_verify_dsse_evidence_envelope(tmp_path: Path) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    artifact_file = tmp_path / "gate-report.json"
    artifact_file.write_bytes(b'{"passed":true}')

    envelope = create_evidence_envelope(
        {"report.json": artifact_file, "sarif.json": b'{"version":"2.1.0"}'},
        metadata={"commit": "abc123", "run_id": "42"},
        private_key=priv_pem,
        key_id="ci-signer-1",
        created_at=NOW,
    )
    assert envelope["payloadType"] == "application/vnd.waiverctl.evidence+json"
    assert len(envelope["payloadSha256"]) == 64
    assert len(envelope["signatures"]) == 1
    assert envelope["signatures"][0]["keyid"] == "ci-signer-1"

    assert verify_evidence_envelope(envelope, pub_pem) is True
    assert verify_evidence_envelope(envelope, pub_pem, key_id="ci-signer-1") is True
    assert verify_evidence_envelope(envelope, pub_pem, key_id="wrong-key") is False

    # Tampering with payload or payloadType breaks verification.
    tampered_payload = dict(envelope)
    tampered_payload["payload"] = base64.b64encode(b'{"tampered":true}').decode("ascii")
    assert verify_evidence_envelope(tampered_payload, pub_pem) is False

    tampered_type = dict(envelope)
    tampered_type["payloadType"] = "application/json"
    assert verify_evidence_envelope(tampered_type, pub_pem) is False


# ---------------------------------------------------------------------------
# Loader & glob matching tests
# ---------------------------------------------------------------------------


def test_load_exceptions_and_policy(tmp_path: Path) -> None:
    exc_file = tmp_path / "exceptions.yml"
    exc_file.write_text(
        """
exceptions:
  - id: EXC-1
    rule_id: CKV_AWS_20
    requester: alice@corp.io
    approver: bob@corp.io
    created_at: "2026-05-01T00:00:00Z"
    expires_at: "2026-05-20T00:00:00Z"
    justification: "Legacy bucket migration in progress"
    file_path: "infra/main.tf"
    ticket: "SEC-1"
    compensating_control: "WAF"
""",
        encoding="utf-8",
    )
    loaded = load_exceptions(exc_file)
    assert len(loaded) == 1
    assert loaded[0].id == "EXC-1"

    dup_file = tmp_path / "dup.yml"
    dup_file.write_text(
        """
- id: EXC-1
  rule_id: R1
  requester: a
  created_at: "2026-05-01T00:00:00Z"
  expires_at: "2026-05-10T00:00:00Z"
  justification: "j"
  file_path: "a.tf"
- id: EXC-1
  rule_id: R1
  requester: a
  created_at: "2026-05-01T00:00:00Z"
  expires_at: "2026-05-10T00:00:00Z"
  justification: "j"
  file_path: "b.tf"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate exception id"):
        load_exceptions(dup_file)

    pol_file = tmp_path / "policy.yml"
    pol_file.write_text(
        """
policy:
  max_renewals: 1
  require_sod: true
  allowed_approvers:
    - sec-lead@corp.io
""",
        encoding="utf-8",
    )
    policy = load_policy(pol_file)
    assert policy.max_renewals == 1
    assert policy.allowed_approvers == ("sec-lead@corp.io",)

    empty_pol = tmp_path / "empty_policy.yml"
    empty_pol.write_text("", encoding="utf-8")
    assert load_policy(empty_pol) == PolicyConfig()


def test_match_glob_and_match_finding() -> None:
    assert match_glob("infra/main.tf", "infra/*.tf") is True
    assert match_glob("infra/sub/main.tf", "infra/*.tf") is False
    assert match_glob("infra/sub/main.tf", "infra/**/*.tf") is True
    assert match_glob("infra/main.tf", "infra/**/*.tf") is True
    assert match_glob("infra\\sub\\main.tf", "./infra/**") is True

    finding = _make_finding(file_path="infra/dev/main.tf")
    exc = _make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/*.tf")
    assert match_finding(exc, finding) is True
    exc_wrong_tool = _make_exception(
        tool="trivy", fingerprint=None, file_path=None, path_glob="infra/dev/*.tf"
    )
    assert match_finding(exc_wrong_tool, finding) is False


# ---------------------------------------------------------------------------
# diff_exceptions semantic diff tests
# ---------------------------------------------------------------------------


def test_diff_exceptions_all_mutation_kinds() -> None:
    base = [
        _make_exception(exc_id="EXC-KEEP"),
        _make_exception(exc_id="EXC-REMOVE"),
        _make_exception(exc_id="EXC-TTL-UP"),
        _make_exception(exc_id="EXC-TTL-DOWN"),
        _make_exception(exc_id="EXC-WIDEN", fingerprint=None, file_path="infra/main.tf"),
        _make_exception(
            exc_id="EXC-NARROW", fingerprint=None, file_path=None, path_glob="infra/**"
        ),
        _make_exception(exc_id="EXC-MATCH-UP", max_matches=1),
        _make_exception(exc_id="EXC-MATCH-DOWN", max_matches=5),
        _make_exception(exc_id="EXC-META", ticket="SEC-1"),
    ]
    head = [
        _make_exception(exc_id="EXC-KEEP"),
        _make_exception(exc_id="EXC-ADD"),
        _make_exception(exc_id="EXC-TTL-UP", expires_at=NOW + timedelta(days=25)),
        _make_exception(exc_id="EXC-TTL-DOWN", expires_at=NOW + timedelta(days=10)),
        _make_exception(
            exc_id="EXC-WIDEN", fingerprint=None, file_path=None, path_glob="infra/**"
        ),
        _make_exception(exc_id="EXC-NARROW", fingerprint=None, file_path="infra/main.tf"),
        _make_exception(exc_id="EXC-MATCH-UP", max_matches=3),
        _make_exception(exc_id="EXC-MATCH-DOWN", max_matches=2),
        _make_exception(exc_id="EXC-META", ticket="SEC-2"),
    ]

    mutations = diff_exceptions(base, head)
    by_id = {m.exception_id: m for m in mutations}

    assert "EXC-KEEP" not in by_id
    assert by_id["EXC-ADD"].kind is DiffMutationKind.ADD
    assert by_id["EXC-ADD"].is_risk_increasing is True
    assert by_id["EXC-REMOVE"].kind is DiffMutationKind.REMOVE
    assert by_id["EXC-REMOVE"].is_risk_increasing is False
    assert by_id["EXC-TTL-UP"].kind is DiffMutationKind.EXTEND_TTL
    assert by_id["EXC-TTL-UP"].is_risk_increasing is True
    assert by_id["EXC-TTL-DOWN"].kind is DiffMutationKind.SHORTEN_TTL
    assert by_id["EXC-WIDEN"].kind is DiffMutationKind.WIDEN_SCOPE
    assert by_id["EXC-WIDEN"].is_risk_increasing is True
    assert by_id["EXC-NARROW"].kind is DiffMutationKind.NARROW_SCOPE
    assert by_id["EXC-NARROW"].is_risk_increasing is False
    assert by_id["EXC-MATCH-UP"].kind is DiffMutationKind.RAISE_MAX_MATCHES
    assert by_id["EXC-MATCH-DOWN"].kind is DiffMutationKind.LOWER_MAX_MATCHES
    assert by_id["EXC-META"].kind is DiffMutationKind.UPDATE_METADATA


def test_diff_exceptions_lateral_and_glob_scope_transitions() -> None:
    # Lateral file change is fail-closed WIDEN_SCOPE.
    lateral = diff_exceptions(
        [_make_exception(fingerprint=None, file_path="infra/a.tf")],
        [_make_exception(fingerprint=None, file_path="infra/b.tf")],
    )
    assert [m.kind for m in lateral] == [DiffMutationKind.WIDEN_SCOPE]

    # Broadening glob -> WIDEN_SCOPE; narrowing glob -> NARROW_SCOPE.
    broaden = diff_exceptions(
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/*.tf")],
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/**")],
    )
    assert [m.kind for m in broaden] == [DiffMutationKind.WIDEN_SCOPE]

    narrow = diff_exceptions(
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/**")],
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/*.tf")],
    )
    assert [m.kind for m in narrow] == [DiffMutationKind.NARROW_SCOPE]

    # Replacing glob with file OUTSIDE the old glob -> fail-closed WIDEN_SCOPE.
    outside = diff_exceptions(
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/**")],
        [_make_exception(fingerprint=None, file_path="prod/main.tf", path_glob=None)],
    )
    assert [m.kind for m in outside] == [DiffMutationKind.WIDEN_SCOPE]


# ---------------------------------------------------------------------------
# evaluate_gate tests
# ---------------------------------------------------------------------------


def test_gate_active_waiver_passes_and_suppresses() -> None:
    finding = _make_finding()
    exc = _make_exception()
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io",))

    report = evaluate_gate([finding], [exc], policy, now=NOW)
    assert report.passed is True
    assert report.total_findings == 1
    assert report.suppressed_findings == 1
    assert report.unwaived_findings == ()
    assert report.evaluations[0].status is ExceptionStatus.ACTIVE
    assert report.evaluations[0].sod_verified is True


def test_gate_expiring_soon_still_suppresses_with_warning() -> None:
    finding = _make_finding()
    exc = _make_exception(expires_at=NOW + timedelta(days=3))
    policy = PolicyConfig(expiring_soon_days=7)

    report = evaluate_gate([finding], [exc], policy, now=NOW)
    assert report.passed is True
    assert report.suppressed_findings == 1
    assert report.evaluations[0].status is ExceptionStatus.EXPIRING_SOON
    assert any("expiring soon" in w for w in report.warnings)


def test_gate_expired_waiver_fails_closed() -> None:
    finding = _make_finding(severity=Severity.HIGH)
    exc = _make_exception(
        created_at=NOW - timedelta(days=20),
        expires_at=NOW - timedelta(days=1),
    )
    report = evaluate_gate([finding], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.suppressed_findings == 0
    assert len(report.unwaived_findings) == 1
    assert report.evaluations[0].status is ExceptionStatus.EXPIRED


def test_gate_sod_self_approval_and_pr_author_checks() -> None:
    finding = _make_finding()
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))

    # 1. Self-approval (case-insensitive)
    self_exc = _make_exception(requester="Alice@Corp.io", approver="alice@corp.io")
    r_self = evaluate_gate([finding], [self_exc], policy, now=NOW)
    assert r_self.passed is False
    assert r_self.evaluations[0].status is ExceptionStatus.INVALID_SOD
    assert r_self.suppressed_findings == 0

    # 2. Approver not in allowed_approvers
    unauth_exc = _make_exception(requester="alice@corp.io", approver="random-dev@corp.io")
    r_unauth = evaluate_gate([finding], [unauth_exc], policy, now=NOW)
    assert r_unauth.passed is False
    assert r_unauth.evaluations[0].status is ExceptionStatus.INVALID_SOD

    # 3. PR author equals exception approver
    valid_exc = _make_exception(requester="alice@corp.io", approver="sec-lead@corp.io")
    r_pr_self = evaluate_gate(
        [finding], [valid_exc], policy, now=NOW, pr_author="sec-lead@corp.io"
    )
    assert r_pr_self.passed is False
    assert r_pr_self.evaluations[0].status is ExceptionStatus.INVALID_SOD

    # 4. Risk-increasing PR mutation without independent PR approver fails; with one passes.
    r_no_pr_app = evaluate_gate(
        [finding],
        [valid_exc],
        policy,
        now=NOW,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=("alice@corp.io",),
    )
    assert r_no_pr_app.passed is False
    assert r_no_pr_app.evaluations[0].status is ExceptionStatus.INVALID_SOD

    r_ok_pr_app = evaluate_gate(
        [finding],
        [valid_exc],
        policy,
        now=NOW,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=("ciso@corp.io",),
    )
    assert r_ok_pr_app.passed is True
    assert r_ok_pr_app.evaluations[0].status is ExceptionStatus.ACTIVE


def test_gate_cryptographic_signature_enforcement() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    finding = _make_finding()
    exc = _make_exception(signature_ref="sig-exc-001")
    policy = PolicyConfig(require_signature=True)

    # Missing signature fails closed when require_signature=True.
    r_missing = evaluate_gate([finding], [exc], policy, now=NOW)
    assert r_missing.passed is False
    assert r_missing.evaluations[0].status is ExceptionStatus.INVALID_SOD
    assert r_missing.evaluations[0].signature_verified is False

    # Valid signature via ApprovalSignature keyed by signature_ref passes.
    sig_b64 = sign_exception(exc, priv_pem)
    r_valid = evaluate_gate(
        [finding],
        [exc],
        policy,
        now=NOW,
        signatures={"sig-exc-001": ApprovalSignature(signature=sig_b64, public_key_pem=pub_pem)},
    )
    assert r_valid.passed is True
    assert r_valid.evaluations[0].signature_verified is True

    # Tampered signature fails closed even when require_signature=False.
    r_tampered = evaluate_gate(
        [finding],
        [exc],
        PolicyConfig(require_signature=False),
        now=NOW,
        signatures={exc.id: ("AAAA", pub_pem)},
    )
    assert r_tampered.passed is False
    assert r_tampered.evaluations[0].status is ExceptionStatus.INVALID_SOD


def test_gate_ttl_renewal_wildcard_and_metadata_policies() -> None:
    finding = _make_finding(severity=Severity.CRITICAL)

    # CRITICAL max TTL is 14d -> 20d fails.
    long_ttl = _make_exception(
        severity=Severity.CRITICAL,
        created_at=NOW,
        expires_at=NOW + timedelta(days=20),
    )
    r_ttl = evaluate_gate([finding], [long_ttl], PolicyConfig(), now=NOW)
    assert r_ttl.passed is False
    assert r_ttl.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # Glob max TTL cap (30d even for LOW severity whose cap is 180d).
    low_finding = _make_finding(severity=Severity.LOW)
    long_glob = _make_exception(
        severity=Severity.LOW,
        fingerprint=None,
        file_path=None,
        path_glob="infra/*.tf",
        created_at=NOW,
        expires_at=NOW + timedelta(days=45),
    )
    r_glob_ttl = evaluate_gate(
        [low_finding], [long_glob], PolicyConfig(glob_max_ttl_days=30), now=NOW
    )
    assert r_glob_ttl.passed is False
    assert r_glob_ttl.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # Wildcard ban on rule_id and blanket path_glob.
    wc_rule = _make_exception(rule_id="CKV_*")
    r_wc1 = evaluate_gate([finding], [wc_rule], PolicyConfig(forbid_wildcards=True), now=NOW)
    assert r_wc1.passed is False
    assert r_wc1.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    wc_glob = _make_exception(fingerprint=None, file_path=None, path_glob="**/*")
    r_wc2 = evaluate_gate([finding], [wc_glob], PolicyConfig(forbid_wildcards=True), now=NOW)
    assert r_wc2.passed is False
    assert r_wc2.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # Renewal cap exceeded.
    r1 = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=5),
        new_expires_at=NOW + timedelta(days=10),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Extension 1",
    )
    r2 = RenewalEntry(
        renewed_at=NOW + timedelta(days=1),
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=15),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Extension 2",
    )
    too_many_renewals = _make_exception(
        created_at=NOW - timedelta(days=5),
        expires_at=NOW + timedelta(days=5),
        renewals=(r1, r2),
    )
    r_ren = evaluate_gate(
        [_make_finding()], [too_many_renewals], PolicyConfig(max_renewals=1), now=NOW
    )
    assert r_ren.passed is False
    assert r_ren.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


def test_gate_scope_creep_and_orphans() -> None:
    f1 = _make_finding(finding_id="f-1", fingerprint="fp-1", file_path="infra/a.tf")
    f2 = _make_finding(finding_id="f-2", fingerprint="fp-2", file_path="infra/b.tf")
    exc = _make_exception(fingerprint=None, file_path=None, path_glob="infra/*.tf", max_matches=1)

    r_creep = evaluate_gate([f1, f2], [exc], PolicyConfig(), now=NOW)
    assert r_creep.passed is False
    assert r_creep.evaluations[0].status is ExceptionStatus.SCOPE_CREEP
    assert r_creep.suppressed_findings == 0
    assert len(r_creep.unwaived_findings) == 2

    # Orphaned exception: warning by default, failure when fail_on_orphans=True.
    orphan = _make_exception(fingerprint="nonexistent-fp")
    r_warn = evaluate_gate([], [orphan], PolicyConfig(fail_on_orphans=False), now=NOW)
    assert r_warn.passed is True
    assert r_warn.evaluations[0].status is ExceptionStatus.ORPHANED
    assert len(r_warn.warnings) == 1

    r_fail = evaluate_gate([], [orphan], PolicyConfig(fail_on_orphans=True), now=NOW)
    assert r_fail.passed is False
    assert r_fail.evaluations[0].status is ExceptionStatus.ORPHANED
    assert len(r_fail.policy_violations) == 1


# ---------------------------------------------------------------------------
# Hypothesis property tests
# ---------------------------------------------------------------------------


@given(
    severities=st.lists(st.sampled_from(list(Severity)), min_size=0, max_size=8),
)
def test_property_gate_fail_closed_and_count_invariant(severities: list[Severity]) -> None:
    findings = [
        _make_finding(
            finding_id=f"f-{i}",
            fingerprint=f"fp-{i}",
            severity=sev,
        )
        for i, sev in enumerate(severities)
    ]
    policy = PolicyConfig()
    report = evaluate_gate(findings, [], policy, now=NOW)
    assert report.suppressed_findings + len(report.unwaived_findings) == report.total_findings
    has_blocking = any(s in policy.fail_on_severities for s in severities)
    assert report.passed is (not has_blocking)


@given(
    identity=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@.-_",
        min_size=1,
        max_size=24,
    ),
    ttl_days=st.integers(min_value=1, max_value=14),
)
def test_property_self_approval_always_blocked(identity: str, ttl_days: int) -> None:
    finding = _make_finding(severity=Severity.LOW)
    exc = _make_exception(
        requester=identity,
        approver=identity.upper(),
        created_at=NOW,
        expires_at=NOW + timedelta(days=ttl_days),
        severity=Severity.LOW,
    )
    report = evaluate_gate([finding], [exc], PolicyConfig(require_sod=True), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD
    assert report.suppressed_findings == 0


@given(
    ttl_days=st.integers(min_value=1, max_value=30),
    max_matches=st.integers(min_value=1, max_value=10),
)
def test_property_diff_reflexive(ttl_days: int, max_matches: int) -> None:
    exc = _make_exception(
        created_at=NOW,
        expires_at=NOW + timedelta(days=ttl_days),
        max_matches=max_matches,
    )
    assert diff_exceptions([exc], [exc]) == []


# ---------------------------------------------------------------------------
# Security hardening regression tests
# ---------------------------------------------------------------------------


def test_crypto_canonical_payload_binds_governance_metadata() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    exc = _make_exception()
    sig = sign_exception(exc, priv_pem)
    base_digest = exception_digest(exc)

    for update in (
        {"requester": "mallory@corp.io"},
        {"compensating_control": "None"},
        {"ticket": "FORGED-999"},
        {"justification": "Tampered justification"},
        {"controls": ("SOC2-CC6.1",)},
    ):
        tampered = exc.model_copy(update=update)
        assert exception_digest(tampered) != base_digest
        assert verify_exception_signature(tampered, sig, pub_pem) is False


def test_crypto_dsse_malformed_cosig_and_pinned_payload_type() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b"{}"},
        private_key=priv_pem,
        key_id="good-key",
        created_at=NOW,
    )
    valid_sig = env["signatures"][0]
    env["signatures"] = [
        {"keyid": "junk", "sig": "!!!not-valid-base64!!!"},
        valid_sig,
    ]
    assert verify_evidence_envelope(env, pub_pem) is True

    foreign_env = create_evidence_envelope(
        {"other.bin": b"foreign"},
        private_key=priv_pem,
        payload_type="application/vnd.in-toto+json",
        created_at=NOW,
    )
    assert verify_evidence_envelope(foreign_env, pub_pem) is False


@pytest.mark.parametrize(
    ("requester", "approver"),
    [
        ("alice@corp.io", "alice@corp.io\u200b"),
        ("alice@corp.io", "alice\u200c@corp.io"),
        ("alice@corp.io", "\ufeffalice@corp.io"),
        ("alice@corp.io", "alice\u00ad@corp.io"),
        ("alice@corp.io", "alice\u2060@corp.io"),
        ("alice", "@alice"),
        ("alice@corp.io", "alice @corp.io"),
        ("alice@corp.io", "\u0430lice@corp.io"),
    ],
)
def test_sod_identity_hardening_blocks_spoofing(requester: str, approver: str) -> None:
    finding = _make_finding()
    exc = _make_exception(requester=requester, approver=approver)
    report = evaluate_gate([finding], [exc], PolicyConfig(require_sod=True), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD
    assert report.suppressed_findings == 0


def test_sod_pr_author_renewal_whitespace_and_handle_checks() -> None:
    finding = _make_finding()
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))

    # PR author == renewal approver
    renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Extension",
    )
    base = [_make_exception(expires_at=NOW + timedelta(days=10), approver="ciso@corp.io")]
    head = _make_exception(
        expires_at=NOW + timedelta(days=10),
        approver="ciso@corp.io",
        renewals=(renewal,),
    )
    r_ren = evaluate_gate(
        [finding],
        [head],
        policy,
        now=NOW,
        base_exceptions=base,
        pr_author="sec-lead@corp.io",
        pr_approvers=("ciso@corp.io",),
    )
    assert r_ren.passed is False
    assert r_ren.evaluations[0].status is ExceptionStatus.INVALID_SOD

    # Whitespace-only pr_author fails closed
    r_ws = evaluate_gate(
        [finding],
        [_make_exception()],
        policy,
        now=NOW,
        base_exceptions=[],
        pr_author="   ",
        pr_approvers=(),
    )
    assert r_ws.passed is False
    assert r_ws.evaluations[0].status is ExceptionStatus.INVALID_SOD

    # Leading '@' handle spoofing on pr_author
    handle_policy = PolicyConfig(allowed_approvers=("sec-lead", "ciso"))
    r_at = evaluate_gate(
        [finding],
        [_make_exception(requester="alice", approver="sec-lead")],
        handle_policy,
        now=NOW,
        pr_author="@sec-lead",
    )
    assert r_at.passed is False
    assert r_at.evaluations[0].status is ExceptionStatus.INVALID_SOD


def test_ttl_renewal_chain_total_cap_and_future_timestamps() -> None:
    finding = _make_finding(severity=Severity.CRITICAL)

    # 1. Disconnected renewal chain (via model_construct to test govern.py defense-in-depth)
    bad_renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=3650),
        new_expires_at=NOW + timedelta(days=3655),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Disconnected",
    )
    disconnected = ExceptionEntry.model_construct(
        id="EXC-DISC",
        rule_id="CKV_AWS_20",
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        created_at=NOW,
        expires_at=NOW + timedelta(days=14),
        justification="Test",
        tool="checkov",
        fingerprint="fp-001",
        file_path="infra/main.tf",
        resource_id=None,
        path_glob=None,
        max_matches=1,
        severity=Severity.CRITICAL,
        compensating_control="WAF",
        ticket="SEC-1",
        controls=(),
        renewals=(bad_renewal,),
        signature_ref=None,
    )
    r_disc = evaluate_gate([finding], [disconnected], PolicyConfig(), now=NOW)
    assert r_disc.passed is False
    assert r_disc.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # 2. Pre-stuffed renewal chain exceeding total max TTL
    r1 = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=14),
        new_expires_at=NOW + timedelta(days=28),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="r1",
    )
    prestuffed = _make_exception(
        created_at=NOW,
        expires_at=NOW + timedelta(days=14),
        severity=Severity.CRITICAL,
        renewals=(r1,),
    )
    r_pre = evaluate_gate([finding], [prestuffed], PolicyConfig(), now=NOW)
    assert r_pre.passed is False
    assert r_pre.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # 3. Future-dated created_at
    future_created = _make_exception(
        created_at=NOW + timedelta(days=30),
        expires_at=NOW + timedelta(days=40),
        severity=Severity.CRITICAL,
    )
    r_fc = evaluate_gate([finding], [future_created], PolicyConfig(), now=NOW)
    assert r_fc.passed is False
    assert r_fc.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # 4. Future-dated renewal.renewed_at (> eval_now, <= new_expires_at)
    future_ren = RenewalEntry(
        renewed_at=NOW + timedelta(days=5),
        previous_expires_at=NOW + timedelta(days=7),
        new_expires_at=NOW + timedelta(days=14),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Post-dated",
    )
    exc_fren = _make_exception(
        created_at=NOW,
        expires_at=NOW + timedelta(days=7),
        severity=Severity.CRITICAL,
        renewals=(future_ren,),
    )
    r_fr = evaluate_gate([finding], [exc_fren], PolicyConfig(), now=NOW)
    assert r_fr.passed is False
    assert r_fr.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


def test_scope_path_glob_diff_and_invisible_metadata_hardening() -> None:
    # 1. '..' path traversal normalization
    assert match_glob("infra/dev/../prod/secrets.tf", "infra/dev/**") is False
    dotdot_diff = diff_exceptions(
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/**")],
        [_make_exception(fingerprint=None, file_path="infra/dev/../prod/main.tf", path_glob=None)],
    )
    assert [m.kind for m in dotdot_diff] == [DiffMutationKind.WIDEN_SCOPE]

    # 2. Blanket '**/*.*' rejected
    for blanket in ("**/*.*", "./**/*.*", "**/?*.*"):
        exc = _make_exception(fingerprint=None, file_path=None, path_glob=blanket)
        rep = evaluate_gate([_make_finding()], [exc], PolicyConfig(forbid_wildcards=True), now=NOW)
        assert rep.passed is False
        assert rep.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    # 3. Dropping path_glob for resource_id / fingerprint is WIDEN_SCOPE
    pivot_res = diff_exceptions(
        [_make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/**")],
        [_make_exception(fingerprint=None, file_path=None, resource_id="aws_db.prod")],
    )
    assert [m.kind for m in pivot_res] == [DiffMutationKind.WIDEN_SCOPE]

    # 4. Glob metacharacter inversion is WIDEN_SCOPE
    for base_g, head_g in (("infra/*", "infra/**.tf"), ("infra/a*.tf", "infra/a**b.tf")):
        inv = diff_exceptions(
            [_make_exception(fingerprint=None, file_path=None, path_glob=base_g)],
            [_make_exception(fingerprint=None, file_path=None, path_glob=head_g)],
        )
        assert [m.kind for m in inv] == [DiffMutationKind.WIDEN_SCOPE]

    # 5. Lateral severity shift HIGH -> MEDIUM is WIDEN_SCOPE
    sev_shift = diff_exceptions(
        [_make_exception(severity=Severity.HIGH)],
        [_make_exception(severity=Severity.MEDIUM)],
    )
    assert [m.kind for m in sev_shift] == [DiffMutationKind.WIDEN_SCOPE]

    # 6. Duplicate-ID shadowing in diff_exceptions raises ValueError
    e1 = _make_exception(exc_id="EXC-DUP", max_matches=10)
    e2 = _make_exception(exc_id="EXC-DUP", max_matches=1)
    with pytest.raises(ValueError, match="duplicate exception id"):
        diff_exceptions([e2], [e1, e2])

    # 7. Zero-width Unicode Cf in ticket / compensating_control fails closed
    zw_exc = _make_exception(ticket="\u200b", compensating_control="\u200c\ufeff")
    r_zw = evaluate_gate([_make_finding()], [zw_exc], PolicyConfig(), now=NOW)
    assert r_zw.passed is False
    assert r_zw.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION
