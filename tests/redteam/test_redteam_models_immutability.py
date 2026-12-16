"""Red-team adversarial tests for waiverctl.models immutability and invariants.

Targets:
- ``extra="forbid"`` across all ``_FrozenModel`` subclasses (direct, dict, JSON, nested).
- ``frozen=True`` immutability (setattr, delattr, mutable container escape, model_copy).
- ``ExceptionEntry`` temporal invariant (``expires_at > created_at``, timezone spoofing).
- ``RenewalEntry`` temporal invariant (``new_expires_at > previous_expires_at``, nesting, chain).
- ``GateReport`` count consistency.

Known bypasses discovered in ``src/waiverctl/models.py`` are marked with
``@pytest.mark.xfail(strict=True, ...)`` so the suite stays green while
documenting each exploitable gap.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any

import pytest
from pydantic import ValidationError

from waiverctl.models import (
    DiffMutation,
    DiffMutationKind,
    ExceptionEntry,
    ExceptionEvaluation,
    FindingIR,
    GateReport,
    PolicyConfig,
    RenewalEntry,
    Severity,
)

T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 1, 31, 0, 0, 0, tzinfo=UTC)
T2 = datetime(2026, 2, 15, 0, 0, 0, tzinfo=UTC)


class _NullOffsetTz(tzinfo):
    """Adversarial tzinfo that makes datetime look aware while utcoffset() is None."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "FAKE"


def _finding_payload() -> dict[str, Any]:
    return {
        "finding_id": "F-1",
        "tool": "checkov",
        "rule_id": "CKV_AWS_19",
        "severity": "high",
        "message": "Unencrypted bucket",
        "fingerprint": "sha256:abc123",
        "file_path": "infra/s3.tf",
        "start_line": 10,
        "resource_id": "aws_s3_bucket.logs",
        "controls": ("SOC2:CC6.1",),
        "metadata": {"env": "prod"},
    }


def _renewal_payload() -> dict[str, Any]:
    return {
        "renewed_at": "2026-01-25T00:00:00Z",
        "previous_expires_at": "2026-01-31T00:00:00Z",
        "new_expires_at": "2026-02-15T00:00:00Z",
        "requester": "alice@example.com",
        "approver": "bob@example.com",
        "reason": "Migration delayed",
        "ticket": "SEC-101",
    }


def _exception_payload() -> dict[str, Any]:
    return {
        "id": "WVR-2026-001",
        "rule_id": "CKV_AWS_19",
        "requester": "alice@example.com",
        "approver": "bob@example.com",
        "created_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-01-31T00:00:00Z",
        "justification": "Legacy bucket migration",
        "fingerprint": "sha256:abc123",
    }


def _policy_payload() -> dict[str, Any]:
    return {}


def _mutation_payload() -> dict[str, Any]:
    return {
        "exception_id": "WVR-2026-001",
        "kind": "add",
    }


def _evaluation_payload() -> dict[str, Any]:
    return {
        "exception_id": "WVR-2026-001",
        "status": "active",
    }


def _gate_report_payload() -> dict[str, Any]:
    return {
        "evaluated_at": "2026-01-15T00:00:00Z",
        "passed": True,
        "total_findings": 1,
        "suppressed_findings": 1,
    }


ALL_MODEL_CASES = [
    pytest.param(FindingIR, _finding_payload, "rule_id", "TAMPERED", id="FindingIR"),
    pytest.param(RenewalEntry, _renewal_payload, "approver", "mallory", id="RenewalEntry"),
    pytest.param(ExceptionEntry, _exception_payload, "approver", "mallory", id="ExceptionEntry"),
    pytest.param(PolicyConfig, _policy_payload, "require_sod", False, id="PolicyConfig"),
    pytest.param(
        DiffMutation, _mutation_payload, "kind", DiffMutationKind.REMOVE, id="DiffMutation"
    ),
    pytest.param(
        ExceptionEvaluation, _evaluation_payload, "sod_verified", True, id="ExceptionEvaluation"
    ),
    pytest.param(GateReport, _gate_report_payload, "passed", False, id="GateReport"),
]


# ---------------------------------------------------------------------------
# 1. Extra fields rejected (extra="forbid")
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("model_cls,payload_fn,_field,_val", ALL_MODEL_CASES)
@pytest.mark.parametrize(
    "rogue_key",
    ["bypass_sod", "extra_field", "_private_inject", "__class__", "model_config"],
)
def test_extra_fields_rejected_across_all_models(
    model_cls: type, payload_fn: Any, _field: str, _val: Any, rogue_key: str
) -> None:
    payload = payload_fn()
    payload[rogue_key] = "injected"

    with pytest.raises(ValidationError) as exc_dict:
        model_cls.model_validate(payload)
    assert any(err["type"] == "extra_forbidden" for err in exc_dict.value.errors())

    with pytest.raises(ValidationError) as exc_json:
        model_cls.model_validate_json(json.dumps(payload))
    assert any(err["type"] == "extra_forbidden" for err in exc_json.value.errors())


def test_nested_extra_fields_rejected() -> None:
    renewal = _renewal_payload()
    renewal["shadow_approver"] = "mallory"
    exc_payload = _exception_payload()
    exc_payload["renewals"] = [renewal]

    with pytest.raises(ValidationError) as exc_info:
        ExceptionEntry.model_validate(exc_payload)
    assert any(err["type"] == "extra_forbidden" for err in exc_info.value.errors())

    finding = _finding_payload()
    finding["suppress_me"] = True
    report_payload = _gate_report_payload()
    report_payload["unwaived_findings"] = [finding]

    with pytest.raises(ValidationError) as rep_exc:
        GateReport.model_validate_json(json.dumps(report_payload))
    assert any(err["type"] == "extra_forbidden" for err in rep_exc.value.errors())


# ---------------------------------------------------------------------------
# 2. Frozen immutability (frozen=True) + container / model_copy bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("model_cls,payload_fn,field_name,new_value", ALL_MODEL_CASES)
def test_frozen_rejects_setattr_and_delattr(
    model_cls: type, payload_fn: Any, field_name: str, new_value: Any
) -> None:
    instance = model_cls.model_validate(payload_fn())

    with pytest.raises(ValidationError) as set_exc:
        setattr(instance, field_name, new_value)
    assert any(err["type"] == "frozen_instance" for err in set_exc.value.errors())

    with pytest.raises(ValidationError) as del_exc:
        delattr(instance, field_name)
    assert any(err["type"] == "frozen_instance" for err in del_exc.value.errors())


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING: PolicyConfig.max_ttl_days is a mutable dict; frozen=True "
        "only blocks attribute rebinding, allowing in-place TTL tampering and "
        "bypassing _validate_ttls."
    ),
)
def test_policy_config_max_ttl_days_deep_immutability() -> None:
    cfg = PolicyConfig()
    with pytest.raises(TypeError):
        cfg.max_ttl_days[Severity.CRITICAL] = -999  # should be MappingProxyType / immutable


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING: FindingIR.metadata is a mutable dict; frozen=True allows "
        "in-place mutation of finding metadata after construction."
    ),
)
def test_finding_ir_metadata_deep_immutability() -> None:
    finding = FindingIR.model_validate(_finding_payload())
    with pytest.raises(TypeError):
        finding.metadata["tampered"] = True  # should be MappingProxyType / immutable


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING: Pydantic v2 model_copy(update=...) skips all validators on "
        "_FrozenModel, allowing creation of ExceptionEntry with expires_at < created_at."
    ),
)
def test_model_copy_enforces_invariants() -> None:
    entry = ExceptionEntry.model_validate(_exception_payload())
    with pytest.raises(ValidationError):
        entry.model_copy(update={"expires_at": T0 - timedelta(days=10)})


# ---------------------------------------------------------------------------
# 3. ExceptionEntry: expires_at <= created_at rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "created_at,expires_at",
    [
        pytest.param(T0, T0, id="exact_equal_utc"),
        pytest.param(T0, T0 - timedelta(microseconds=1), id="earlier_by_1us"),
        pytest.param(T0, T0 - timedelta(seconds=1), id="earlier_by_1s"),
        pytest.param(T0, T0 - timedelta(days=365), id="earlier_by_1y"),
        pytest.param(
            datetime(2026, 1, 1, 2, 0, 0, tzinfo=timezone(timedelta(hours=2))),
            datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
            id="cross_tz_equal_instant",
        ),
        pytest.param(
            datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
            datetime(2026, 1, 1, 5, 0, 0, tzinfo=timezone(timedelta(hours=6))),
            id="cross_tz_higher_wallclock_earlier_utc",
        ),
    ],
)
def test_exception_expires_at_le_created_at_rejected(
    created_at: datetime, expires_at: datetime
) -> None:
    with pytest.raises(ValidationError, match="strictly after"):
        ExceptionEntry(
            id="WVR-EDGE",
            rule_id="CKV_AWS_19",
            requester="alice@example.com",
            created_at=created_at,
            expires_at=expires_at,
            justification="Red-team boundary probe",
            fingerprint="sha256:abc123",
        )


def test_exception_expires_at_le_created_at_rejected_via_json() -> None:
    payload = _exception_payload()
    payload["created_at"] = "2026-01-01T05:00:00+05:00"
    payload["expires_at"] = "2026-01-01T00:00:00Z"
    with pytest.raises(ValidationError, match="strictly after"):
        ExceptionEntry.model_validate_json(json.dumps(payload))


def test_exception_rejects_naive_and_null_offset_tzinfo() -> None:
    fake_aware = datetime(2026, 1, 1, 0, 0, 0, tzinfo=_NullOffsetTz())
    with pytest.raises(ValidationError, match="timezone-aware"):
        ExceptionEntry(
            id="WVR-TZ",
            rule_id="CKV_AWS_19",
            requester="alice@example.com",
            created_at=fake_aware,
            expires_at=T1,
            justification="Fake tzinfo probe",
            fingerprint="sha256:abc123",
        )

    naive_json = _exception_payload()
    naive_json["expires_at"] = "2026-01-31T00:00:00"
    with pytest.raises(ValidationError, match="timezone-aware"):
        ExceptionEntry.model_validate_json(json.dumps(naive_json))


def test_exception_accepts_one_microsecond_strict_delta_and_normalizes_utc() -> None:
    plus3 = timezone(timedelta(hours=3))
    c_at = datetime(2026, 1, 1, 3, 0, 0, tzinfo=plus3)
    e_at = T0 + timedelta(microseconds=1)
    entry = ExceptionEntry(
        id="WVR-1US",
        rule_id="CKV_AWS_19",
        requester="alice@example.com",
        created_at=c_at,
        expires_at=e_at,
        justification="Strict positive boundary",
        fingerprint="sha256:abc123",
    )
    assert entry.created_at == T0
    assert entry.created_at.tzinfo == UTC
    assert entry.expires_at == e_at


# ---------------------------------------------------------------------------
# 4. RenewalEntry: new_expires_at <= previous_expires_at rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "previous_expires_at,new_expires_at",
    [
        pytest.param(T1, T1, id="exact_equal_utc"),
        pytest.param(T1, T1 - timedelta(microseconds=1), id="earlier_by_1us"),
        pytest.param(T1, T1 - timedelta(days=10), id="earlier_by_10d"),
        pytest.param(
            datetime(2026, 1, 31, 5, 0, 0, tzinfo=timezone(timedelta(hours=5))),
            datetime(2026, 1, 31, 0, 0, 0, tzinfo=UTC),
            id="cross_tz_equal_instant",
        ),
        pytest.param(
            datetime(2026, 1, 31, 0, 0, 0, tzinfo=UTC),
            datetime(2026, 1, 31, 1, 0, 0, tzinfo=timezone(timedelta(hours=2))),
            id="cross_tz_higher_wallclock_earlier_utc",
        ),
    ],
)
def test_renewal_new_expires_le_previous_rejected(
    previous_expires_at: datetime, new_expires_at: datetime
) -> None:
    with pytest.raises(ValidationError, match="strictly after"):
        RenewalEntry(
            renewed_at=T0,
            previous_expires_at=previous_expires_at,
            new_expires_at=new_expires_at,
            requester="alice@example.com",
            approver="bob@example.com",
            reason="Renewal rollback attempt",
        )


def test_nested_invalid_renewal_rejected_in_exception_entry() -> None:
    bad_renewal = _renewal_payload()
    bad_renewal["previous_expires_at"] = "2026-01-31T02:00:00+02:00"
    bad_renewal["new_expires_at"] = "2026-01-31T00:00:00Z"

    payload = _exception_payload()
    payload["renewals"] = [bad_renewal]
    with pytest.raises(ValidationError, match="strictly after"):
        ExceptionEntry.model_validate_json(json.dumps(payload))


def test_renewal_rejects_null_offset_tzinfo() -> None:
    fake_aware = datetime(2026, 1, 20, 0, 0, 0, tzinfo=_NullOffsetTz())
    with pytest.raises(ValidationError, match="timezone-aware"):
        RenewalEntry(
            renewed_at=fake_aware,
            previous_expires_at=T1,
            new_expires_at=T2,
            requester="alice@example.com",
            approver="bob@example.com",
            reason="Fake tzinfo",
        )


def test_renewal_accepts_one_microsecond_strict_delta() -> None:
    r = RenewalEntry(
        renewed_at=T0,
        previous_expires_at=T1,
        new_expires_at=T1 + timedelta(microseconds=1),
        requester="alice@example.com",
        approver="bob@example.com",
        reason="Strict positive boundary",
    )
    assert r.new_expires_at == T1 + timedelta(microseconds=1)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING: ExceptionEntry does not validate renewal chain continuity "
        "(previous_expires_at != entry.expires_at or non-monotonic renewals) and "
        "RenewalEntry does not reject renewed_at > new_expires_at."
    ),
)
def test_exception_renewal_chain_continuity_enforced() -> None:
    disconnected = RenewalEntry(
        renewed_at=T2 + timedelta(days=30),  # renewed AFTER new_expires_at
        previous_expires_at=T0 - timedelta(days=100),  # unrelated to entry.expires_at
        new_expires_at=T0 - timedelta(days=90),  # earlier than entry.created_at
        requester="alice@example.com",
        approver="bob@example.com",
        reason="Disconnected renewal chain probe",
    )
    with pytest.raises(ValidationError):
        ExceptionEntry(
            id="WVR-CHAIN",
            rule_id="CKV_AWS_19",
            requester="alice@example.com",
            created_at=T0,
            expires_at=T1,
            justification="Chain integrity test",
            fingerprint="sha256:abc123",
            renewals=(disconnected,),
        )


# ---------------------------------------------------------------------------
# 5. Secondary model-layer accounting invariant
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING: GateReport._validate_counts checks suppressed_findings <= total "
        "and len(unwaived_findings) <= total separately, allowing suppressed + unwaived > total."
    ),
)
def test_gate_report_rejects_impossible_suppressed_plus_unwaived_total() -> None:
    finding = FindingIR.model_validate(_finding_payload())
    with pytest.raises(ValidationError):
        GateReport(
            evaluated_at=T0,
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            unwaived_findings=(finding,),
        )
