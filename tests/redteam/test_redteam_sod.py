"""Adversarial red-team tests for waiverctl Segregation of Duties (SoD) invariants.

Targets:
1. Direct and renewal self-approval.
2. Case-insensitive, whitespace, Unicode NFKC/invisible-char, homoglyph, and handle spoofing.
3. PR author == approver (entry, renewal, risk-increasing diff, whitespace pr_author).
4. Unlisted approver enforcement (entry, renewal, pr_approvers, empty allowlist fail-open).

Tests marked ``xfail(strict=True)`` document live SoD bypasses in ``waiverctl.govern``:
each asserts the security invariant and is verified to fail against the current code.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from waiverctl.govern import evaluate_gate
from waiverctl.models import (
    ExceptionEntry,
    ExceptionStatus,
    FindingIR,
    PolicyConfig,
    RenewalEntry,
    Severity,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _finding(
    *,
    finding_id: str = "f-sod-1",
    rule_id: str = "CKV_AWS_20",
    severity: Severity = Severity.HIGH,
    fingerprint: str = "fp-sod-1",
) -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool="checkov",
        rule_id=rule_id,
        severity=severity,
        message="Public S3 bucket ACL",
        fingerprint=fingerprint,
        file_path="infra/main.tf",
        resource_id="aws_s3_bucket.logs",
    )


def _exc(
    *,
    exc_id: str = "EXC-SOD-1",
    requester: str = "alice@corp.io",
    approver: str | None = "sec-lead@corp.io",
    renewals: tuple[RenewalEntry, ...] = (),
) -> ExceptionEntry:
    return ExceptionEntry(
        id=exc_id,
        rule_id="CKV_AWS_20",
        requester=requester,
        approver=approver,
        created_at=NOW - timedelta(days=2),
        expires_at=NOW + timedelta(days=10),
        justification="Temporary migration exception",
        tool="checkov",
        fingerprint="fp-sod-1",
        file_path="infra/main.tf",
        severity=Severity.HIGH,
        compensating_control="WAF + CloudFront OAC",
        ticket="SEC-9001",
        renewals=renewals,
    )


def _assert_invalid_sod(
    entry: ExceptionEntry,
    policy: PolicyConfig,
    *,
    base_exceptions: list[ExceptionEntry] | None = None,
    pr_author: str | None = None,
    pr_approvers: tuple[str, ...] = (),
) -> None:
    report = evaluate_gate(
        [_finding()],
        [entry],
        policy,
        now=NOW,
        base_exceptions=base_exceptions,
        pr_author=pr_author,
        pr_approvers=pr_approvers,
    )
    status = report.evaluations[0].status
    assert report.passed is False, f"SoD bypass: gate passed with status={status}"
    assert report.suppressed_findings == 0
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD
    assert report.evaluations[0].sod_verified is False


# ---------------------------------------------------------------------------
# 1. Self-approval & missing approver
# ---------------------------------------------------------------------------


def test_direct_self_approval_blocked() -> None:
    policy = PolicyConfig(allowed_approvers=("alice@corp.io", "sec-lead@corp.io"))
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver="alice@corp.io"), policy)


@pytest.mark.parametrize("bad_approver", [None, "", "   ", "\t\r\n", "\u00a0"])
def test_missing_or_whitespace_approver_blocked(bad_approver: str | None) -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver=bad_approver), policy)


def test_renewal_self_approval_blocked() -> None:
    policy = PolicyConfig(allowed_approvers=("alice@corp.io", "sec-lead@corp.io"))
    renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="  ALICE@CORP.IO\t",
        reason="Need more time",
    )
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io", renewals=(renewal,)),
        policy,
    )


# ---------------------------------------------------------------------------
# 2. Case-insensitive, whitespace, Unicode & handle spoofing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("requester", "approver"),
    [
        ("alice@corp.io", "ALICE@CORP.IO"),
        ("Alice@Corp.io", "alice@corp.io"),
        ("alice@corp.io", "  alice@corp.io  "),
        ("alice@corp.io", "\talice@corp.io\n"),
        ("alice@corp.io", "\u00a0alice@corp.io\u00a0"),
        ("alice@corp.io", "\uff41\uff4c\uff49\uff43\uff45@corp.io"),  # fullwidth NFKC
        ("strasse@corp.io", "stra\u00dfe@corp.io"),  # German sharp-s casefold
        ("\u00e1lice@corp.io", "a\u0301lice@corp.io"),  # NFC vs NFD combining accent
    ],
)
def test_case_edge_whitespace_and_nfkc_spoofing_blocked(requester: str, approver: str) -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester=requester, approver=approver), policy)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:_norm_identity): NFKC+strip+casefold does not strip "
        "Unicode Cf invisible/zero-width/bidi characters; self-approval bypasses SoD when "
        "allowed_approvers is empty."
    ),
)
@pytest.mark.parametrize(
    "spoofed_approver",
    [
        "alice@corp.io\u200b",  # ZERO WIDTH SPACE
        "alice\u200c@corp.io",  # ZERO WIDTH NON-JOINER
        "\ufeffalice@corp.io",  # BOM / ZWNBSP
        "alice\u00ad@corp.io",  # SOFT HYPHEN
        "alice\u2060@corp.io",  # WORD JOINER
    ],
)
def test_invisible_unicode_cf_self_approval_bypass(spoofed_approver: str) -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver=spoofed_approver), policy)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:_norm_identity): leading '@' handle prefix is not "
        "normalized; 'alice' vs '@alice' bypasses self-approval SoD."
    ),
)
def test_github_at_prefix_handle_self_approval_bypass() -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester="alice", approver="@alice"), policy)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:_norm_identity): internal whitespace is not stripped or "
        "rejected; 'alice @corp.io' bypasses self-approval SoD."
    ),
)
def test_internal_whitespace_self_approval_bypass() -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver="alice @corp.io"), policy)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:_norm_identity): cross-script confusables (Cyrillic "
        "U+0430 vs Latin 'a') are not detected; bypasses self-approval SoD when allowlist is empty."
    ),
)
def test_cyrillic_homoglyph_self_approval_bypass() -> None:
    policy = PolicyConfig(require_sod=True)
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver="\u0430lice@corp.io"), policy)


# ---------------------------------------------------------------------------
# 3. pr_author == approver & PR-level SoD
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pr_author",
    [
        "sec-lead@corp.io",
        "SEC-LEAD@CORP.IO",
        "  sec-lead@corp.io\t",
        "\uff53\uff45\uff43-lead@corp.io",
    ],
)
def test_pr_author_equals_approver_variants_blocked(pr_author: str) -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io"),
        policy,
        pr_author=pr_author,
    )


@pytest.mark.parametrize(
    "pr_approvers",
    [
        (),
        ("alice@corp.io",),
        ("ALICE@CORP.IO",),
        ("  alice@corp.io  ",),
        ("   ",),
    ],
)
def test_risk_increasing_pr_blocks_missing_or_self_pr_approver(
    pr_approvers: tuple[str, ...],
) -> None:
    policy = PolicyConfig(allowed_approvers=("alice@corp.io", "sec-lead@corp.io"))
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io"),
        policy,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=pr_approvers,
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:542-547): pr_author is only compared to entry.approver, "
        "NOT renewal.approver; PR author can self-approve a renewal in their own PR."
    ),
)
def test_pr_author_equals_renewal_approver_bypass() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="sec-lead@corp.io",
        reason="Renewal self-approved by PR author",
    )
    base = [_exc(requester="alice@corp.io", approver="ciso@corp.io")]
    head = _exc(requester="alice@corp.io", approver="ciso@corp.io", renewals=(renewal,))
    _assert_invalid_sod(
        head,
        policy,
        base_exceptions=base,
        pr_author="sec-lead@corp.io",
        pr_approvers=("ciso@corp.io",),
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:542): whitespace-only pr_author ('   ') skips the entire "
        "PR SoD block, allowing risk-increasing ADD mutations with zero pr_approvers."
    ),
)
def test_whitespace_pr_author_skips_risk_increasing_pr_sod_bypass() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io",))
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io"),
        policy,
        base_exceptions=[],
        pr_author="   ",
        pr_approvers=(),
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:_norm_identity): pr_author='@sec-lead' does not match "
        "entry.approver='sec-lead', bypassing pr_author == approver SoD."
    ),
)
def test_pr_author_at_prefix_spoofing_bypass() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead", "ciso"))
    _assert_invalid_sod(
        _exc(requester="alice", approver="sec-lead"),
        policy,
        pr_author="@sec-lead",
    )


# ---------------------------------------------------------------------------
# 4. Unlisted approver enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unlisted",
    [
        "rogue@corp.io",
        "sec-lead@evil.io",
        "sec-lead@corp.io.evil.tld",
        "sec-lead@corp.io\u200b",
    ],
)
def test_unlisted_entry_approver_blocked(unlisted: str) -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    _assert_invalid_sod(_exc(requester="alice@corp.io", approver=unlisted), policy)


def test_listed_approver_case_and_whitespace_variant_still_valid() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io",))
    report = evaluate_gate(
        [_finding()],
        [_exc(requester="alice@corp.io", approver="  SEC-LEAD@CORP.IO  ")],
        policy,
        now=NOW,
    )
    assert report.passed is True
    assert report.evaluations[0].status is ExceptionStatus.ACTIVE
    assert report.evaluations[0].sod_verified is True


def test_unlisted_renewal_approver_blocked() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io",))
    renewal = RenewalEntry(
        renewed_at=NOW,
        previous_expires_at=NOW + timedelta(days=10),
        new_expires_at=NOW + timedelta(days=20),
        requester="alice@corp.io",
        approver="rogue-approver@corp.io",
        reason="Unauthorized renewal",
    )
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io", renewals=(renewal,)),
        policy,
    )


def test_unlisted_pr_approver_blocked() -> None:
    policy = PolicyConfig(allowed_approvers=("sec-lead@corp.io", "ciso@corp.io"))
    # Risk-increasing PR mutation with only an unlisted PR approver.
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io"),
        policy,
        base_exceptions=[],
        pr_author="alice@corp.io",
        pr_approvers=("rogue-reviewer@corp.io",),
    )
    # Non-risk-increasing PR with only an unlisted PR approver supplied.
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="sec-lead@corp.io"),
        policy,
        pr_author="alice@corp.io",
        pr_approvers=("rogue-reviewer@corp.io",),
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM FINDING (govern.py:523, models.py:174): PolicyConfig defaults to "
        "require_sod=True with allowed_approvers=(), which fails OPEN and accepts any "
        "fabricated/unlisted approver identity."
    ),
)
def test_empty_allowed_approvers_default_fails_open_for_unlisted_approver() -> None:
    policy = PolicyConfig(require_sod=True)  # allowed_approvers=() by default
    _assert_invalid_sod(
        _exc(requester="alice@corp.io", approver="unlisted-attacker@evil.invalid"),
        policy,
    )
