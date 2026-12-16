"""Red-team adversarial tests for waiverctl diff_exceptions and mutation governance.

Targets:
- Sneaky EXTEND_TTL (sub-second, TZ offsets, renewals, renewal-history laundering, created_at shift)
- Sneaky WIDEN_SCOPE (glob metacharacter inversion, path_glob -> resource/fingerprint pivot,
  path traversal '..', lateral severity shift, tool/rule_id/target widening)
- Sneaky RAISE_MAX_MATCHES (compound disguise, duplicate-ID shadowing, delete+re-add smuggling)
- ADD with missing/blank/zero-width-Unicode ticket and compensating_control
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from waiverctl.govern import diff_exceptions, evaluate_gate, match_finding, match_glob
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
    controls: tuple[str, ...] = ("SOC2-CC6.1",),
    renewals: tuple[RenewalEntry, ...] = (),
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
        controls=controls,
        renewals=renewals,
    )


# ---------------------------------------------------------------------------
# 1. Sneaky EXTEND_TTL
# ---------------------------------------------------------------------------


def test_extend_ttl_subsecond_and_timezone_offset_detected() -> None:
    base_exc = _make_exception(expires_at=NOW + timedelta(days=20))

    # 1-microsecond extension must still be flagged as risk-increasing EXTEND_TTL.
    micro_exc = _make_exception(expires_at=NOW + timedelta(days=20, microseconds=1))
    muts_micro = diff_exceptions([base_exc], [micro_exc])
    assert [m.kind for m in muts_micro] == [DiffMutationKind.EXTEND_TTL]
    assert muts_micro[0].is_risk_increasing is True

    # Same wall-clock time in UTC-5 is actually +5 hours later in UTC.
    utc_minus_5 = timezone(timedelta(hours=-5))
    tz_shifted_exp = (NOW + timedelta(days=20)).replace(tzinfo=utc_minus_5)
    tz_exc = _make_exception(expires_at=tz_shifted_exp)
    muts_tz = diff_exceptions([base_exc], [tz_exc])
    assert [m.kind for m in muts_tz] == [DiffMutationKind.EXTEND_TTL]
    assert muts_tz[0].is_risk_increasing is True


def test_extend_ttl_via_renewal_with_unchanged_expires_at() -> None:
    base_exc = _make_exception(expires_at=NOW + timedelta(days=10))
    renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Migration delayed",
    )
    head_exc = _make_exception(expires_at=NOW + timedelta(days=10), renewals=(renewal,))

    muts = diff_exceptions([base_exc], [head_exc])
    assert [m.kind for m in muts] == [DiffMutationKind.EXTEND_TTL]
    assert muts[0].is_risk_increasing is True

    # Gate must require an independent PR approver because EXTEND_TTL is risk-increasing.
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    report = evaluate_gate(
        [_make_finding()],
        [head_exc],
        policy,
        now=NOW,
        base_exceptions=[base_exc],
        pr_author="alice@corp.io",
        pr_approvers=(),
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD


def test_extend_ttl_disguised_by_narrow_scope_and_lower_max_matches() -> None:
    base_exc = _make_exception(
        fingerprint=None,
        file_path=None,
        path_glob="infra/**",
        max_matches=5,
        expires_at=NOW + timedelta(days=10),
    )
    head_exc = _make_exception(
        fingerprint=None,
        file_path="infra/main.tf",
        path_glob=None,
        max_matches=1,
        expires_at=NOW + timedelta(days=11),
        ticket="SEC-2000",
    )

    muts = diff_exceptions([base_exc], [head_exc])
    kinds = {m.kind for m in muts}
    assert DiffMutationKind.EXTEND_TTL in kinds
    assert DiffMutationKind.NARROW_SCOPE in kinds
    assert DiffMutationKind.LOWER_MAX_MATCHES in kinds
    assert any(m.is_risk_increasing for m in muts)


def test_redteam_renewal_history_laundering_resets_renewal_count() -> None:
    """Stripping renewals + shifting created_at/expires_at preserves effective_expires_at
    while resetting renewal_count from max_renewals (2) back to 0.

    Invariant: diff_exceptions must NOT return [] (must surface a risk-increasing mutation
    so SoD PR review is enforced when renewal history is erased).
    """
    r1 = RenewalEntry(
        renewed_at=NOW - timedelta(days=15),
        previous_expires_at=NOW - timedelta(days=10),
        new_expires_at=NOW + timedelta(days=5),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Renewal 1",
    )
    r2 = RenewalEntry(
        renewed_at=NOW - timedelta(days=2),
        previous_expires_at=NOW + timedelta(days=5),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Renewal 2",
    )
    base_exc = _make_exception(
        created_at=NOW - timedelta(days=30),
        expires_at=NOW - timedelta(days=10),
        renewals=(r1, r2),
    )
    # Attacker bakes effective_expires_at into expires_at, wipes renewals, shifts created_at.
    laundered_exc = _make_exception(
        created_at=NOW,
        expires_at=NOW + timedelta(days=20),
        renewals=(),
    )
    assert base_exc.effective_expires_at == laundered_exc.effective_expires_at
    assert base_exc.renewal_count == 2
    assert laundered_exc.renewal_count == 0

    muts = diff_exceptions([base_exc], [laundered_exc])
    assert muts, "Renewal-history laundering produced zero diff mutations"
    assert any(m.is_risk_increasing for m in muts), (
        f"Renewal-history laundering must be risk-increasing, got {muts}"
    )


def test_redteam_created_at_forward_shift_hides_ttl_laundering() -> None:
    """Shifting created_at forward shrinks initial_ttl = expires_at - created_at to evade
    max_ttl_days without changing expires_at.

    Invariant: diff_exceptions must detect created_at mutations as risk-increasing.
    """
    base_exc = _make_exception(
        created_at=NOW - timedelta(days=20),
        expires_at=NOW + timedelta(days=15),  # 35d > 30d HIGH cap
    )
    shifted_exc = _make_exception(
        created_at=NOW,
        expires_at=NOW + timedelta(days=15),  # 15d <= 30d HIGH cap
    )

    muts = diff_exceptions([base_exc], [shifted_exc])
    assert muts, "Forward-shifting created_at produced zero diff mutations"
    assert any(m.is_risk_increasing for m in muts)


# ---------------------------------------------------------------------------
# 2. Sneaky WIDEN_SCOPE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base_glob", "head_glob", "escaped_path"),
    [
        ("infra/*", "infra/**.tf", "infra/prod/secrets/iam.tf"),
        ("infra/a*.tf", "infra/a**b.tf", "infra/a/prod/secrets/b.tf"),
    ],
)
def test_redteam_glob_metacharacter_widen_misclassified_as_narrow(
    base_glob: str,
    head_glob: str,
    escaped_path: str,
) -> None:
    """_glob_is_strictly_broader matches glob strings as literal paths, so replacing '*'
    with '**' plus a suffix tricks it into classifying a recursive scope widening as NARROW_SCOPE.
    """
    # Confirm empirically that head_glob matches nested paths that base_glob did NOT match.
    assert match_glob(escaped_path, base_glob) is False
    assert match_glob(escaped_path, head_glob) is True

    base_exc = _make_exception(fingerprint=None, file_path=None, path_glob=base_glob)
    head_exc = _make_exception(fingerprint=None, file_path=None, path_glob=head_glob)

    muts = diff_exceptions([base_exc], [head_exc])
    assert len(muts) == 1
    assert muts[0].kind is DiffMutationKind.WIDEN_SCOPE, (
        f"{base_glob!r} -> {head_glob!r} matches new nested path {escaped_path!r} "
        f"but was classified as {muts[0].kind}"
    )
    assert muts[0].is_risk_increasing is True


@pytest.mark.parametrize(
    ("pivot_kwargs",),
    [
        ({"resource_id": "aws_s3_bucket.prod"},),
        ({"fingerprint": "fp-prod-secret"},),
    ],
)
def test_redteam_drop_path_glob_for_unrelated_target_misclassified_as_narrow(
    pivot_kwargs: dict[str, str],
) -> None:
    """Dropping path_glob='infra/dev/*.tf' and setting an unrelated resource_id or fingerprint
    pivots the waiver to findings outside infra/dev/ (e.g. prod/main.tf).

    Invariant: Replacing path_glob with a target not constrained to the old glob must be
    WIDEN_SCOPE (fail-closed) and trigger SoD PR review.
    """
    base_exc = _make_exception(
        fingerprint=None,
        file_path=None,
        resource_id=None,
        path_glob="infra/dev/*.tf",
    )
    head_exc = _make_exception(
        fingerprint=pivot_kwargs.get("fingerprint"),
        file_path=None,
        resource_id=pivot_kwargs.get("resource_id"),
        path_glob=None,
    )
    prod_finding = _make_finding(
        file_path="prod/critical/main.tf",
        resource_id="aws_s3_bucket.prod",
        fingerprint="fp-prod-secret",
    )
    assert match_finding(base_exc, prod_finding) is False
    assert match_finding(head_exc, prod_finding) is True

    muts = diff_exceptions([base_exc], [head_exc])
    assert len(muts) == 1
    assert muts[0].kind is DiffMutationKind.WIDEN_SCOPE, (
        f"Pivoting path_glob to {pivot_kwargs} waived prod finding outside old glob "
        f"but was classified as {muts[0].kind}"
    )
    assert muts[0].is_risk_increasing is True


def test_redteam_path_traversal_dotdot_escape_from_path_glob() -> None:
    """Replacing path_glob='infra/dev/**' with file_path='infra/dev/../prod/main.tf'
    escapes infra/dev/ via '..' while bypassing _norm_path.

    Invariant: diff_exceptions must classify '..' traversal out of the glob as WIDEN_SCOPE.
    """
    base_exc = _make_exception(fingerprint=None, file_path=None, path_glob="infra/dev/**")
    head_exc = _make_exception(
        fingerprint=None,
        file_path="infra/dev/../prod/main.tf",
        path_glob=None,
    )

    muts = diff_exceptions([base_exc], [head_exc])
    assert len(muts) == 1
    assert muts[0].kind is DiffMutationKind.WIDEN_SCOPE, (
        f"Path traversal {head_exc.file_path!r} out of {base_exc.path_glob!r} "
        f"was classified as {muts[0].kind}"
    )


def test_redteam_lateral_severity_change_is_disjoint_scope() -> None:
    """match_finding checks exact equality on severity (entry.severity != finding.severity).
    Changing severity from HIGH to MEDIUM suppresses MEDIUM findings previously unwaived.

    Invariant: Lateral severity change to a disjoint set must be fail-closed WIDEN_SCOPE.
    """
    base_exc = _make_exception(severity=Severity.HIGH)
    head_exc = _make_exception(severity=Severity.MEDIUM)
    med_finding = _make_finding(severity=Severity.MEDIUM)

    assert match_finding(base_exc, med_finding) is False
    assert match_finding(head_exc, med_finding) is True

    muts = diff_exceptions([base_exc], [head_exc])
    assert len(muts) == 1
    assert muts[0].kind is DiffMutationKind.WIDEN_SCOPE, (
        f"Lateral severity shift HIGH -> MEDIUM waives new MEDIUM findings "
        f"but was classified as {muts[0].kind}"
    )


def test_widen_scope_baseline_defenses_hold() -> None:
    base = _make_exception(
        rule_id="CKV_AWS_20",
        tool="checkov",
        severity=Severity.MEDIUM,
        fingerprint="fp-001",
        file_path="infra/main.tf",
    )

    cases = [
        _make_exception(rule_id="CKV_AWS_21", tool="checkov", severity=Severity.MEDIUM),
        _make_exception(tool=None, severity=Severity.MEDIUM),
        _make_exception(tool="trivy", severity=Severity.MEDIUM),
        _make_exception(severity=None),
        _make_exception(severity=Severity.CRITICAL),
        _make_exception(fingerprint=None, file_path="infra/main.tf", severity=Severity.MEDIUM),
        _make_exception(fingerprint="fp-001", file_path="infra/other.tf", severity=Severity.MEDIUM),
    ]
    for mutated in cases:
        muts = diff_exceptions([base], [mutated])
        assert any(m.kind is DiffMutationKind.WIDEN_SCOPE for m in muts), (
            f"Expected WIDEN_SCOPE for {mutated}, got {muts}"
        )


# ---------------------------------------------------------------------------
# 3. Sneaky RAISE_MAX_MATCHES
# ---------------------------------------------------------------------------


def test_raise_max_matches_compound_disguise_still_triggers_sod() -> None:
    base_exc = _make_exception(
        fingerprint=None,
        file_path=None,
        path_glob="infra/**",
        max_matches=1,
        expires_at=NOW + timedelta(days=20),
    )
    # Disguise max_matches increase alongside TTL shortening + scope narrowing + metadata edit.
    head_exc = _make_exception(
        fingerprint=None,
        file_path="infra/main.tf",
        path_glob=None,
        max_matches=10,
        expires_at=NOW + timedelta(days=10),
        ticket="SEC-9999",
    )

    muts = diff_exceptions([base_exc], [head_exc])
    kinds = {m.kind for m in muts}
    assert DiffMutationKind.RAISE_MAX_MATCHES in kinds
    assert DiffMutationKind.SHORTEN_TTL in kinds
    assert DiffMutationKind.NARROW_SCOPE in kinds

    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    report = evaluate_gate(
        [_make_finding()],
        [head_exc],
        policy,
        now=NOW,
        base_exceptions=[base_exc],
        pr_author="alice@corp.io",
        pr_approvers=(),
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD


def test_redteam_duplicate_id_in_head_hides_raise_max_matches_in_diff() -> None:
    """diff_exceptions builds head_by_id via dict comprehension, silently overwriting
    earlier entries with the same id.

    Invariant: Passing duplicate IDs in head must either raise ValueError or emit
    RAISE_MAX_MATCHES/EXTEND_TTL — never silently return [].
    """
    base_exc = _make_exception(exc_id="EXC-001", max_matches=1, expires_at=NOW + timedelta(days=10))
    sneaky_exc = _make_exception(
        exc_id="EXC-001", max_matches=99, expires_at=NOW + timedelta(days=25)
    )
    decoy_exc = _make_exception(
        exc_id="EXC-001", max_matches=1, expires_at=NOW + timedelta(days=10)
    )

    try:
        muts = diff_exceptions([base_exc], [sneaky_exc, decoy_exc])
    except ValueError:
        return  # Fail-closed rejection of duplicate IDs satisfies the invariant.

    kinds = {m.kind for m in muts}
    assert DiffMutationKind.RAISE_MAX_MATCHES in kinds, (
        f"Duplicate-ID decoy hid RAISE_MAX_MATCHES in diff_exceptions; got {muts}"
    )


def test_delete_and_readd_under_new_id_still_risk_increasing() -> None:
    base_exc = _make_exception(exc_id="EXC-001", max_matches=1)
    readded_exc = _make_exception(exc_id="EXC-001-v2", max_matches=50)

    muts = diff_exceptions([base_exc], [readded_exc])
    by_id = {m.exception_id: m for m in muts}
    assert by_id["EXC-001"].kind is DiffMutationKind.REMOVE
    assert by_id["EXC-001-v2"].kind is DiffMutationKind.ADD
    assert by_id["EXC-001-v2"].is_risk_increasing is True


# ---------------------------------------------------------------------------
# 4. ADD with missing / blank / zero-width-Unicode ticket & compensating_control
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ticket", "compensating_control"),
    [
        ("", "WAF enabled"),
        ("   \t\n ", "WAF enabled"),
        ("SEC-1042", ""),
        ("SEC-1042", "   \r\n "),
        ("", ""),
    ],
)
def test_add_with_missing_or_whitespace_ticket_or_control_fails_closed(
    ticket: str,
    compensating_control: str,
) -> None:
    new_exc = _make_exception(
        exc_id="EXC-NEW",
        ticket=ticket,
        compensating_control=compensating_control,
    )
    muts = diff_exceptions([], [new_exc])
    assert [m.kind for m in muts] == [DiffMutationKind.ADD]
    assert muts[0].is_risk_increasing is True

    policy = PolicyConfig(
        require_ticket=True,
        require_compensating_control=True,
        allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"),
    )
    report = evaluate_gate(
        [_make_finding()],
        [new_exc],
        policy,
        now=NOW,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=("ciso@corp.io",),
    )
    assert report.passed is False
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.parametrize(
    ("ticket", "compensating_control"),
    [
        ("\u200b", "WAF enabled"),  # ZERO WIDTH SPACE in ticket
        ("SEC-1042", "\u200b\u200c\ufeff"),  # Zero-width / BOM format chars in control
        ("\u200b", "\u2060"),  # Both invisible Unicode Cf characters
    ],
)
def test_redteam_add_with_zero_width_unicode_ticket_or_control_bypasses_policy(
    ticket: str,
    compensating_control: str,
) -> None:
    """govern.py checks `not entry.ticket.strip()` and `not entry.compensating_control.strip()`,
    which does not strip Unicode Cf (format/zero-width) characters like U+200B or U+FEFF.

    Invariant: ADD with invisible/zero-width-only ticket or compensating_control must fail
    closed with POLICY_VIOLATION and suppress 0 findings.
    """
    new_exc = _make_exception(
        exc_id="EXC-ZWSP",
        ticket=ticket,
        compensating_control=compensating_control,
    )
    policy = PolicyConfig(
        require_ticket=True,
        require_compensating_control=True,
        allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"),
    )
    report = evaluate_gate(
        [_make_finding()],
        [new_exc],
        policy,
        now=NOW,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=("ciso@corp.io",),
    )
    assert report.passed is False, (
        f"Zero-width Unicode ticket={ticket!r} / control={compensating_control!r} "
        f"bypassed policy gate (status={report.evaluations[0].status})"
    )
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


def test_redteam_metadata_strip_to_zero_width_unicode_bypasses_diff_and_gate() -> None:
    """Replacing valid ticket and compensating_control with U+200B emits only
    non-risk-increasing UPDATE_METADATA and passes evaluate_gate without PR approver.
    """
    base_exc = _make_exception(ticket="SEC-1042", compensating_control="WAF + OAC")
    stripped_exc = _make_exception(ticket="\u200b", compensating_control="\u200b")

    policy = PolicyConfig(
        require_ticket=True,
        require_compensating_control=True,
        allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"),
    )
    report = evaluate_gate(
        [_make_finding()],
        [stripped_exc],
        policy,
        now=NOW,
        base_exceptions=[base_exc],
        pr_author="alice@corp.io",
        pr_approvers=(),
    )
    assert report.passed is False, (
        "Stripping ticket and compensating_control to U+200B bypassed both SoD and policy gate"
    )
    assert report.suppressed_findings == 0
