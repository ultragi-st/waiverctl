"""Red-team adversarial tests for waiverctl TTL, renewal-chain, and clock invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path

import pytest
from pydantic import ValidationError

from waiverctl.govern import evaluate_gate, load_exceptions
from waiverctl.models import (
    ExceptionEntry,
    ExceptionStatus,
    FindingIR,
    PolicyConfig,
    RenewalEntry,
    Severity,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


class _BrokenTzInfo(tzinfo):
    """Timezone stub returning utcoffset() == None to test aware-datetime guards."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return "BROKEN"


def _finding(severity: Severity = Severity.CRITICAL) -> FindingIR:
    return FindingIR(
        finding_id="f-1",
        tool="checkov",
        rule_id="CKV_AWS_20",
        severity=severity,
        message="Public S3 bucket",
        fingerprint="fp-001",
        file_path="infra/main.tf",
    )


def _exc(
    *,
    created_at: datetime = NOW - timedelta(days=1),
    expires_at: datetime = NOW + timedelta(days=10),
    severity: Severity = Severity.CRITICAL,
    renewals: tuple[RenewalEntry, ...] = (),
) -> ExceptionEntry:
    return ExceptionEntry(
        id="EXC-RT-1",
        rule_id="CKV_AWS_20",
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        created_at=created_at,
        expires_at=expires_at,
        justification="Red-team test waiver",
        tool="checkov",
        fingerprint="fp-001",
        file_path="infra/main.tf",
        severity=severity,
        compensating_control="WAF + OAC",
        ticket="SEC-9001",
        renewals=renewals,
    )


# ---------------------------------------------------------------------------
# 1. Exact boundary expires_at == now & sub-second clock edges
# ---------------------------------------------------------------------------


def test_boundary_expires_at_equals_now_fails_closed() -> None:
    exc = _exc(created_at=NOW - timedelta(days=5), expires_at=NOW)
    report = evaluate_gate([_finding()], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.EXPIRED
    assert report.evaluations[0].days_remaining == 0


def test_boundary_expires_at_one_microsecond_before_now() -> None:
    exc = _exc(
        created_at=NOW - timedelta(days=5),
        expires_at=NOW - timedelta(microseconds=1),
    )
    report = evaluate_gate([_finding()], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.EXPIRED
    assert report.evaluations[0].days_remaining == -1


def test_boundary_expires_at_one_microsecond_after_now() -> None:
    exc = _exc(
        created_at=NOW - timedelta(days=5),
        expires_at=NOW + timedelta(microseconds=1),
    )
    report = evaluate_gate(
        [_finding()], [exc], PolicyConfig(expiring_soon_days=0), now=NOW
    )
    assert report.passed is True
    assert report.suppressed_findings == 1
    assert report.evaluations[0].status is ExceptionStatus.EXPIRING_SOON
    assert report.evaluations[0].days_remaining == 0


def test_boundary_initial_ttl_exact_max_vs_plus_one_microsecond() -> None:
    exact = _exc(created_at=NOW, expires_at=NOW + timedelta(days=14))
    r_exact = evaluate_gate([_finding()], [exact], PolicyConfig(), now=NOW)
    assert r_exact.passed is True
    assert r_exact.evaluations[0].status is ExceptionStatus.ACTIVE

    over = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=14, microseconds=1),
    )
    r_over = evaluate_gate([_finding()], [over], PolicyConfig(), now=NOW)
    assert r_over.passed is False
    assert r_over.suppressed_findings == 0
    assert r_over.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


def test_boundary_expiring_soon_floor_rounding() -> None:
    policy = PolicyConfig(expiring_soon_days=7)

    # 7d + 23h59m59s floors to 7 days_remaining -> still EXPIRING_SOON.
    edge_in = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=7, hours=23, minutes=59, seconds=59),
    )
    r_in = evaluate_gate([_finding()], [edge_in], policy, now=NOW)
    assert r_in.evaluations[0].days_remaining == 7
    assert r_in.evaluations[0].status is ExceptionStatus.EXPIRING_SOON

    # Exactly 8d -> ACTIVE.
    edge_out = _exc(created_at=NOW, expires_at=NOW + timedelta(days=8))
    r_out = evaluate_gate([_finding()], [edge_out], policy, now=NOW)
    assert r_out.evaluations[0].days_remaining == 8
    assert r_out.evaluations[0].status is ExceptionStatus.ACTIVE


# ---------------------------------------------------------------------------
# 2. Naive vs UTC & timezone offset smuggling
# ---------------------------------------------------------------------------


def test_naive_and_broken_tz_datetimes_rejected() -> None:
    naive_start = datetime(2026, 6, 1, 0, 0, 0)
    naive_end = datetime(2026, 6, 10, 0, 0, 0)

    with pytest.raises(ValidationError, match="timezone-aware"):
        _exc(created_at=naive_start, expires_at=NOW + timedelta(days=5))

    with pytest.raises(ValidationError, match="timezone-aware"):
        _exc(created_at=NOW, expires_at=naive_end)

    with pytest.raises(ValidationError, match="timezone-aware"):
        _exc(
            created_at=datetime(2026, 6, 1, 0, 0, 0, tzinfo=_BrokenTzInfo()),
            expires_at=NOW + timedelta(days=5),
        )

    with pytest.raises(ValidationError, match="timezone-aware"):
        RenewalEntry(
            renewed_at=naive_start,
            previous_expires_at=NOW,
            new_expires_at=NOW + timedelta(days=5),
            requester="alice@corp.io",
            approver="sec-lead@corp.io",
            reason="naive renewal",
        )

    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate_gate([_finding()], [_exc()], PolicyConfig(), now=naive_start)

    with pytest.raises(ValueError, match="timezone-aware"):
        evaluate_gate(
            [_finding()],
            [_exc()],
            PolicyConfig(),
            now=datetime(2026, 6, 1, 12, 0, 0, tzinfo=_BrokenTzInfo()),
        )


def test_yaml_naive_and_date_only_timestamps_rejected(tmp_path: Path) -> None:
    naive_yaml = tmp_path / "naive.yml"
    naive_yaml.write_text(
        """
- id: EXC-NAIVE
  rule_id: CKV_AWS_20
  requester: alice@corp.io
  approver: sec-lead@corp.io
  created_at: 2026-06-01T00:00:00
  expires_at: 2026-06-10T00:00:00Z
  justification: naive timestamp
  file_path: infra/main.tf
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError, match="timezone-aware"):
        load_exceptions(naive_yaml)

    date_only_yaml = tmp_path / "date_only.yml"
    date_only_yaml.write_text(
        """
- id: EXC-DATE
  rule_id: CKV_AWS_20
  requester: alice@corp.io
  approver: sec-lead@corp.io
  created_at: 2026-06-01
  expires_at: 2026-06-10
  justification: date-only yaml scalar
  file_path: infra/main.tf
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError, match="timezone-aware"):
        load_exceptions(date_only_yaml)


def test_mixed_timezone_offsets_cannot_smuggle_ttl_or_bypass_expiry() -> None:
    # Same instant expressed in UTC+05:30 vs UTC-04:00 must still expire at equality.
    tz_ist = timezone(timedelta(hours=5, minutes=30))
    tz_edt = timezone(timedelta(hours=-4))
    exp_ist = NOW.astimezone(tz_ist)
    now_edt = NOW.astimezone(tz_edt)
    exc = _exc(created_at=(NOW - timedelta(days=5)).astimezone(tz_ist), expires_at=exp_ist)

    report = evaluate_gate([_finding()], [exc], PolicyConfig(), now=now_edt)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.EXPIRED

    # Extreme offsets (-12h / +14h) with 14d+1s real UTC delta must still trigger POLICY_VIOLATION.
    tz_m12 = timezone(timedelta(hours=-12))
    tz_p14 = timezone(timedelta(hours=14))
    c_at = NOW.astimezone(tz_m12)
    e_at = (NOW + timedelta(days=14, seconds=1)).astimezone(tz_p14)
    exc_smuggle = _exc(created_at=c_at, expires_at=e_at)

    r_smuggle = evaluate_gate([_finding()], [exc_smuggle], PolicyConfig(), now=NOW)
    assert r_smuggle.passed is False
    assert r_smuggle.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


# ---------------------------------------------------------------------------
# 3. Renewal chains & clock-skew TTL bypasses (confirmed red-team findings)
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING [CRITICAL]: RenewalEntry.previous_expires_at is never linked to "
        "entry.expires_at or prior renewal.new_expires_at; a single 10d renewal with "
        "previous_expires_at=NOW+36500d teleports effective_expires_at 100 years forward."
    ),
)
def test_redteam_disconnected_renewal_previous_expires_at_teleports_ttl() -> None:
    teleport_renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=36500),
        new_expires_at=NOW + timedelta(days=36510),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Teleported renewal anchor",
    )
    exc = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=14),
        severity=Severity.CRITICAL,
        renewals=(teleport_renewal,),
    )
    report = evaluate_gate([_finding(Severity.CRITICAL)], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING [HIGH]: Chained renewals pre-stuffed on day 0 extend CRITICAL waiver "
        "to 42d (3x max_ttl_days=14) because evaluate_gate only bounds per-hop renewal_delta, "
        "not cumulative TTL or remaining TTL from eval_now."
    ),
)
def test_redteam_prestuffed_renewal_chain_exceeds_max_ttl_on_day_zero() -> None:
    r1 = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=14),
        new_expires_at=NOW + timedelta(days=28),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Pre-stuffed renewal 1",
    )
    r2 = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=28),
        new_expires_at=NOW + timedelta(days=42),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Pre-stuffed renewal 2",
    )
    exc = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=14),
        severity=Severity.CRITICAL,
        renewals=(r1, r2),
    )
    report = evaluate_gate([_finding(Severity.CRITICAL)], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING [HIGH]: Future-dated created_at (NOW+365d) with 14d initial_ttl is "
        "immediately ACTIVE at eval_now=NOW, suppressing a CRITICAL finding for 379 days."
    ),
)
def test_redteam_future_created_at_bypasses_max_ttl_from_now() -> None:
    exc = _exc(
        created_at=NOW + timedelta(days=365),
        expires_at=NOW + timedelta(days=379),
        severity=Severity.CRITICAL,
    )
    report = evaluate_gate([_finding(Severity.CRITICAL)], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.suppressed_findings == 0


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING [MEDIUM]: Future-dated RenewalEntry.renewed_at (NOW+30d) is honored "
        "immediately at eval_now=NOW without rejecting future renewal timestamps."
    ),
)
def test_redteam_future_renewed_at_honored_before_renewal_time() -> None:
    future_renewal = RenewalEntry(
        renewed_at=NOW + timedelta(days=30),
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=24),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Post-dated renewal",
    )
    exc = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=10),
        severity=Severity.CRITICAL,
        renewals=(future_renewal,),
    )
    report = evaluate_gate([_finding(Severity.CRITICAL)], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


def test_renewal_single_hop_over_max_ttl_and_over_max_count_rejected() -> None:
    over_hop = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=24, seconds=1),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="14d+1s single hop",
    )
    exc_hop = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=10),
        severity=Severity.CRITICAL,
        renewals=(over_hop,),
    )
    r_hop = evaluate_gate([_finding(Severity.CRITICAL)], [exc_hop], PolicyConfig(), now=NOW)
    assert r_hop.passed is False
    assert r_hop.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION

    r1 = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=5),
        new_expires_at=NOW + timedelta(days=10),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="r1",
    )
    exc_count = _exc(
        created_at=NOW,
        expires_at=NOW + timedelta(days=5),
        severity=Severity.CRITICAL,
        renewals=(r1,),
    )
    r_count = evaluate_gate(
        [_finding(Severity.CRITICAL)],
        [exc_count],
        PolicyConfig(max_renewals=0),
        now=NOW,
    )
    assert r_count.passed is False
    assert r_count.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


# ---------------------------------------------------------------------------
# 4. Negative days & zero-duration edges
# ---------------------------------------------------------------------------


def test_negative_and_zero_policy_day_limits_rejected() -> None:
    with pytest.raises(ValidationError, match="must be >= 1"):
        PolicyConfig(max_ttl_days={Severity.CRITICAL: -14})

    with pytest.raises(ValidationError, match="must be >= 1"):
        PolicyConfig(max_ttl_days={Severity.HIGH: 0})

    with pytest.raises(ValidationError):
        PolicyConfig(glob_max_ttl_days=-1)

    with pytest.raises(ValidationError):
        PolicyConfig(glob_max_ttl_days=0)

    with pytest.raises(ValidationError):
        PolicyConfig(expiring_soon_days=-1)

    with pytest.raises(ValidationError):
        PolicyConfig(max_renewals=-1)


def test_negative_and_zero_exception_and_renewal_durations_rejected() -> None:
    with pytest.raises(ValidationError, match="strictly after"):
        _exc(created_at=NOW, expires_at=NOW - timedelta(days=1))

    with pytest.raises(ValidationError, match="strictly after"):
        _exc(created_at=NOW, expires_at=NOW)

    with pytest.raises(ValidationError, match="strictly after"):
        RenewalEntry(
            renewed_at=NOW,
            previous_expires_at=NOW + timedelta(days=5),
            new_expires_at=NOW + timedelta(days=4),
            requester="alice@corp.io",
            approver="sec-lead@corp.io",
            reason="negative renewal days",
        )

    with pytest.raises(ValidationError, match="strictly after"):
        RenewalEntry(
            renewed_at=NOW,
            previous_expires_at=NOW + timedelta(days=5),
            new_expires_at=NOW + timedelta(days=5),
            requester="alice@corp.io",
            approver="sec-lead@corp.io",
            reason="zero renewal days",
        )


def test_expired_exception_negative_days_remaining_fails_closed() -> None:
    exc = _exc(
        created_at=NOW - timedelta(days=15),
        expires_at=NOW - timedelta(days=5),
    )
    report = evaluate_gate([_finding()], [exc], PolicyConfig(), now=NOW)
    assert report.passed is False
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.EXPIRED
    assert report.evaluations[0].days_remaining == -5
