"""Unit and property-based tests for waiverctl frozen Pydantic v2 models."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from waiverctl import (
    DiffMutation,
    DiffMutationKind,
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    PolicyConfig,
    RenewalEntry,
    Severity,
)


def _sample_finding(finding_id: str = "F-1") -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool="checkov",
        rule_id="CKV_AWS_19",
        severity=Severity.HIGH,
        message="Ensure all data stored in the S3 bucket is securely encrypted at rest",
        fingerprint="sha256:abcdef123456",
        file_path="infra/s3.tf",
        start_line=12,
        resource_id="aws_s3_bucket.logs",
        controls=("SOC2:CC6.1", "NIST:SC-28"),
    )


def _sample_exception(
    *,
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
    renewals: tuple[RenewalEntry, ...] = (),
) -> ExceptionEntry:
    c_at = created_at or datetime(2026, 1, 1, tzinfo=UTC)
    e_at = expires_at or datetime(2026, 1, 31, tzinfo=UTC)
    return ExceptionEntry(
        id="WVR-2026-001",
        tool="checkov",
        rule_id="CKV_AWS_19",
        fingerprint="sha256:abcdef123456",
        max_matches=1,
        severity=Severity.HIGH,
        requester="alice@example.com",
        approver="bob@example.com",
        created_at=c_at,
        expires_at=e_at,
        justification="Legacy bucket scheduled for migration",
        compensating_control="Bucket restricted to VPC endpoint only",
        ticket="SEC-42",
        renewals=renewals,
    )


def test_severity_ranking() -> None:
    ordered = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [s.rank for s in ordered] == [1, 2, 3, 4, 5]
    assert Severity.CRITICAL.is_at_least(Severity.HIGH)
    assert Severity.HIGH.is_at_least(Severity.HIGH)
    assert not Severity.MEDIUM.is_at_least(Severity.HIGH)


def test_finding_ir_frozen_and_validation() -> None:
    finding = _sample_finding()
    with pytest.raises(ValidationError):
        finding.rule_id = "OTHER"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        FindingIR(
            finding_id=" ",
            tool="checkov",
            rule_id="CKV_AWS_19",
            severity=Severity.HIGH,
            message="msg",
            fingerprint="fp",
        )

    with pytest.raises(ValidationError):
        FindingIR(
            finding_id="F-2",
            tool="checkov",
            rule_id="CKV_AWS_19",
            severity=Severity.HIGH,
            message="msg",
            fingerprint="fp",
            file_path="   ",
        )

    with pytest.raises(ValidationError):
        FindingIR(
            finding_id="F-3",
            tool="checkov",
            rule_id="CKV_AWS_19",
            severity=Severity.HIGH,
            message="msg",
            fingerprint="fp",
            extra_field="nope",  # type: ignore[call-arg]
        )


def test_renewal_entry_and_effective_expiry() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = datetime(2026, 1, 31, tzinfo=UTC)
    t2 = datetime(2026, 2, 15, tzinfo=UTC)

    renewal = RenewalEntry(
        renewed_at=datetime(2026, 1, 28, tzinfo=UTC),
        previous_expires_at=t1,
        new_expires_at=t2,
        requester="alice@example.com",
        approver="carol@example.com",
        reason="Migration blocked on vendor",
        ticket="SEC-42",
    )
    entry = _sample_exception(created_at=t0, expires_at=t1, renewals=(renewal,))
    assert entry.effective_expires_at == t2
    assert entry.renewal_count == 1

    with pytest.raises(ValidationError, match="strictly after"):
        RenewalEntry(
            renewed_at=t1,
            previous_expires_at=t1,
            new_expires_at=t1,
            requester="alice",
            approver="bob",
            reason="invalid",
        )


def test_exception_entry_invariants() -> None:
    # Naive datetime rejected
    with pytest.raises(ValidationError, match="timezone-aware"):
        ExceptionEntry(
            id="WVR-1",
            rule_id="R1",
            fingerprint="fp",
            requester="alice",
            created_at=datetime(2026, 1, 1),
            expires_at=datetime(2026, 1, 10, tzinfo=UTC),
            justification="reason",
        )

    # expires_at <= created_at rejected
    t0 = datetime(2026, 1, 10, tzinfo=UTC)
    with pytest.raises(ValidationError, match="strictly after"):
        _sample_exception(created_at=t0, expires_at=t0)

    # Missing scope target rejected
    with pytest.raises(ValidationError, match="at least one scope target"):
        ExceptionEntry(
            id="WVR-2",
            rule_id="R1",
            requester="alice",
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
            expires_at=datetime(2026, 1, 10, tzinfo=UTC),
            justification="reason",
        )

    # Non-UTC offset normalized to UTC
    plus2 = timezone(timedelta(hours=2))
    entry = _sample_exception(
        created_at=datetime(2026, 1, 1, 2, 0, tzinfo=plus2),
        expires_at=datetime(2026, 1, 2, 2, 0, tzinfo=plus2),
    )
    assert entry.created_at.tzinfo == UTC
    assert entry.created_at.hour == 0


def test_policy_config_defaults_and_validation() -> None:
    cfg = PolicyConfig()
    assert cfg.max_ttl_days[Severity.CRITICAL] == 14
    assert cfg.require_sod is True
    assert cfg.forbid_wildcards is True

    with pytest.raises(ValidationError, match="must be >= 1"):
        PolicyConfig(max_ttl_days={Severity.CRITICAL: 0})


def test_diff_mutation_classification() -> None:
    for kind in (
        DiffMutationKind.ADD,
        DiffMutationKind.EXTEND_TTL,
        DiffMutationKind.WIDEN_SCOPE,
        DiffMutationKind.RAISE_MAX_MATCHES,
    ):
        m = DiffMutation(exception_id="WVR-1", kind=kind)
        assert m.is_risk_increasing is True

    for kind in (
        DiffMutationKind.REMOVE,
        DiffMutationKind.SHORTEN_TTL,
        DiffMutationKind.NARROW_SCOPE,
        DiffMutationKind.LOWER_MAX_MATCHES,
        DiffMutationKind.UPDATE_METADATA,
    ):
        m = DiffMutation(exception_id="WVR-1", kind=kind)
        assert m.is_risk_increasing is False


def test_exception_evaluation_and_gate_report_roundtrip() -> None:
    assert ExceptionStatus.ACTIVE.is_valid_for_suppression is True
    assert ExceptionStatus.EXPIRING_SOON.is_valid_for_suppression is True
    for status in (
        ExceptionStatus.EXPIRED,
        ExceptionStatus.ORPHANED,
        ExceptionStatus.INVALID_SOD,
        ExceptionStatus.SCOPE_CREEP,
        ExceptionStatus.POLICY_VIOLATION,
    ):
        assert status.is_valid_for_suppression is False

    ev = ExceptionEvaluation(
        exception_id="WVR-2026-001",
        status=ExceptionStatus.ACTIVE,
        matched_finding_ids=("F-1",),
        days_remaining=12,
        sod_verified=True,
        signature_verified=True,
    )
    assert ev.match_count == 1

    report = GateReport(
        evaluated_at=datetime(2026, 1, 15, tzinfo=UTC),
        passed=False,
        total_findings=2,
        suppressed_findings=1,
        unwaived_findings=(_sample_finding("F-2"),),
        evaluations=(ev,),
        mutations=(DiffMutation(exception_id="WVR-2026-001", kind=DiffMutationKind.ADD),),
        policy_violations=("Unwaived high severity finding F-2",),
    )
    restored = GateReport.model_validate_json(report.model_dump_json())
    assert restored == report

    with pytest.raises(ValidationError, match="suppressed_findings"):
        GateReport(
            evaluated_at=datetime(2026, 1, 15, tzinfo=UTC),
            passed=True,
            total_findings=1,
            suppressed_findings=2,
        )


@given(
    delta_seconds=st.integers(min_value=1, max_value=365 * 86400),
    max_matches=st.integers(min_value=1, max_value=1000),
)
def test_exception_entry_json_roundtrip_property(delta_seconds: int, max_matches: int) -> None:
    created = datetime(2026, 1, 1, tzinfo=UTC)
    expires = created + timedelta(seconds=delta_seconds)
    entry = ExceptionEntry(
        id="WVR-PROP",
        rule_id="CKV_AWS_1",
        resource_id="aws_s3_bucket.demo",
        max_matches=max_matches,
        requester="dev@example.com",
        created_at=created,
        expires_at=expires,
        justification="Property test waiver",
    )
    assert ExceptionEntry.model_validate_json(entry.model_dump_json()) == entry


def test_immutable_mapping_fields_and_roundtrip() -> None:
    cfg = PolicyConfig()
    with pytest.raises(TypeError):
        cfg.max_ttl_days[Severity.CRITICAL] = -1  # type: ignore[index]

    restored_cfg = PolicyConfig.model_validate_json(cfg.model_dump_json())
    assert restored_cfg == cfg
    with pytest.raises(TypeError):
        restored_cfg.max_ttl_days[Severity.HIGH] = 999  # type: ignore[index]

    raw_meta: dict[str, object] = {"env": "prod", "nested": {"owner": "sec"}, "tags": ["a", "b"]}
    finding = FindingIR(
        finding_id="F-IMM",
        tool="checkov",
        rule_id="CKV_AWS_19",
        severity=Severity.HIGH,
        message="Unencrypted bucket",
        fingerprint="sha256:123",
        metadata=raw_meta,
    )
    # Mutating caller dict does not leak into model.
    raw_meta["env"] = "dev"
    assert finding.metadata["env"] == "prod"
    with pytest.raises(TypeError):
        finding.metadata["tampered"] = True  # type: ignore[index]
    with pytest.raises(TypeError):
        finding.metadata["nested"]["owner"] = "mallory"
    assert finding.metadata["tags"] == ("a", "b")

    restored_finding = FindingIR.model_validate_json(finding.model_dump_json())
    assert restored_finding == finding


def test_model_copy_revalidates_and_supports_deep_copy() -> None:
    entry = _sample_exception()
    updated = entry.model_copy(update={"max_matches": 3})
    assert updated.max_matches == 3

    with pytest.raises(ValidationError, match="strictly after"):
        entry.model_copy(update={"expires_at": entry.created_at - timedelta(days=1)})

    with pytest.raises(ValidationError):
        entry.model_copy(update={"rogue_field": "injected"})

    cfg_copy = PolicyConfig().model_copy(deep=True)
    assert cfg_copy == PolicyConfig()
    with pytest.raises(TypeError):
        cfg_copy.max_ttl_days[Severity.LOW] = 1  # type: ignore[index]


def test_renewal_chain_continuity_and_timestamp_validation() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = datetime(2026, 1, 31, tzinfo=UTC)
    t2 = datetime(2026, 2, 15, tzinfo=UTC)
    t3 = datetime(2026, 3, 1, tzinfo=UTC)

    r1 = RenewalEntry(
        renewed_at=datetime(2026, 1, 28, tzinfo=UTC),
        previous_expires_at=t1,
        new_expires_at=t2,
        requester="alice@example.com",
        approver="bob@example.com",
        reason="First extension",
    )
    r2 = RenewalEntry(
        renewed_at=datetime(2026, 2, 14, tzinfo=UTC),
        previous_expires_at=t2,
        new_expires_at=t3,
        requester="alice@example.com",
        approver="carol@example.com",
        reason="Second extension",
    )
    valid = _sample_exception(created_at=t0, expires_at=t1, renewals=(r1, r2))
    assert valid.effective_expires_at == t3

    # Disconnected first renewal (previous_expires_at != entry.expires_at)
    gap_r1 = RenewalEntry(
        renewed_at=datetime(2026, 1, 28, tzinfo=UTC),
        previous_expires_at=t1 + timedelta(days=1),
        new_expires_at=t2,
        requester="alice@example.com",
        approver="bob@example.com",
        reason="Gap",
    )
    with pytest.raises(ValidationError, match="previous_expires_at must equal prior expiration"):
        _sample_exception(created_at=t0, expires_at=t1, renewals=(gap_r1,))

    # Disconnected second renewal (previous_expires_at != r1.new_expires_at)
    gap_r2 = RenewalEntry(
        renewed_at=datetime(2026, 2, 14, tzinfo=UTC),
        previous_expires_at=t1,
        new_expires_at=t3,
        requester="alice@example.com",
        approver="carol@example.com",
        reason="Out of order",
    )
    with pytest.raises(ValidationError, match="previous_expires_at must equal prior expiration"):
        _sample_exception(created_at=t0, expires_at=t1, renewals=(r1, gap_r2))

    # renewed_at > new_expires_at rejected on ExceptionEntry
    late_renewal = RenewalEntry(
        renewed_at=t2 + timedelta(seconds=1),
        previous_expires_at=t1,
        new_expires_at=t2,
        requester="alice@example.com",
        approver="bob@example.com",
        reason="Backdated renewal",
    )
    with pytest.raises(ValidationError, match="renewed_at must be on or before new_expires_at"):
        _sample_exception(created_at=t0, expires_at=t1, renewals=(late_renewal,))


def test_gate_report_rejects_suppressed_plus_unwaived_exceeding_total() -> None:
    with pytest.raises(ValidationError, match="suppressed_findings \\+ len\\(unwaived_findings\\)"):
        GateReport(
            evaluated_at=datetime(2026, 1, 15, tzinfo=UTC),
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            unwaived_findings=(_sample_finding("F-1"),),
        )


@pytest.mark.parametrize("degenerate", ["/", "./", ".///", "\\", "\\\\", ".", "./."])
def test_exception_entry_rejects_degenerate_path_targets(degenerate: str) -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = datetime(2026, 1, 10, tzinfo=UTC)
    with pytest.raises(ValidationError):
        ExceptionEntry(
            id="WVR-DEG-FP",
            rule_id="CKV_AWS_19",
            requester="alice",
            created_at=t0,
            expires_at=t1,
            justification="Degenerate path probe",
            file_path=degenerate,
        )
    with pytest.raises(ValidationError):
        ExceptionEntry(
            id="WVR-DEG-GLOB",
            rule_id="CKV_AWS_19",
            requester="alice",
            created_at=t0,
            expires_at=t1,
            justification="Degenerate glob probe",
            path_glob=degenerate,
        )


def test_exception_entry_rejects_whitespace_only_secondary_targets() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = datetime(2026, 1, 10, tzinfo=UTC)
    with pytest.raises(ValidationError, match="fingerprint cannot be empty"):
        ExceptionEntry(
            id="WVR-WS-1",
            rule_id="CKV_AWS_19",
            requester="alice",
            created_at=t0,
            expires_at=t1,
            justification="Secondary target probe",
            file_path="infra/s3.tf",
            fingerprint="   ",
        )
    with pytest.raises(ValidationError, match="resource_id cannot be empty"):
        ExceptionEntry(
            id="WVR-WS-2",
            rule_id="CKV_AWS_19",
            requester="alice",
            created_at=t0,
            expires_at=t1,
            justification="Secondary target probe",
            fingerprint="sha256:abc",
            resource_id="\t",
        )
    with pytest.raises(ValidationError, match="slash/dot-only"):
        ExceptionEntry(
            id="WVR-WS-3",
            rule_id="CKV_AWS_19",
            requester="alice",
            created_at=t0,
            expires_at=t1,
            justification="Secondary degenerate path probe",
            fingerprint="sha256:abc",
            file_path="./",
        )
