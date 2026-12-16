"""Red-team tests: blast-radius, wildcard widening, orphaned exceptions, and empty targets."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from waiverctl.govern import diff_exceptions, evaluate_gate, match_finding, match_glob
from waiverctl.models import (
    DiffMutationKind,
    ExceptionEntry,
    ExceptionStatus,
    FindingIR,
    PolicyConfig,
    Severity,
)

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _finding(
    *,
    finding_id: str = "f-1",
    tool: str = "checkov",
    rule_id: str = "CKV_AWS_20",
    severity: Severity = Severity.HIGH,
    fingerprint: str = "fp-1",
    file_path: str | None = "infra/dev/main.tf",
    resource_id: str | None = "aws_s3_bucket.dev",
) -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        message="Public S3 bucket",
        fingerprint=fingerprint,
        file_path=file_path,
        resource_id=resource_id,
    )


def _exc(
    *,
    exc_id: str = "EXC-1",
    rule_id: str = "CKV_AWS_20",
    requester: str = "alice@corp.io",
    approver: str | None = "sec-lead@corp.io",
    created_at: datetime = NOW - timedelta(days=2),
    expires_at: datetime = NOW + timedelta(days=10),
    justification: str = "Temporary waiver",
    tool: str | None = "checkov",
    fingerprint: str | None = None,
    file_path: str | None = None,
    resource_id: str | None = None,
    path_glob: str | None = "infra/dev/*.tf",
    max_matches: int = 1,
    severity: Severity | None = Severity.HIGH,
    compensating_control: str = "WAF + OAC",
    ticket: str = "SEC-100",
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
    )


# ---------------------------------------------------------------------------
# 1. Blast-radius & max_matches enforcement
# ---------------------------------------------------------------------------


def test_max_matches_boundary_exact_vs_exceeded_fails_closed() -> None:
    """Matching == max_matches suppresses; max_matches + 1 triggers SCOPE_CREEP and suppresses 0."""
    policy = PolicyConfig()
    f1 = _finding(finding_id="f-1", fingerprint="fp-1", file_path="infra/dev/a.tf")
    f2 = _finding(finding_id="f-2", fingerprint="fp-2", file_path="infra/dev/b.tf")
    f3 = _finding(finding_id="f-3", fingerprint="fp-3", file_path="infra/dev/c.tf")
    entry = _exc(path_glob="infra/dev/*.tf", max_matches=2)

    ok_report = evaluate_gate([f1, f2], [entry], policy, now=NOW)
    assert ok_report.passed is True
    assert ok_report.suppressed_findings == 2
    assert ok_report.evaluations[0].status is ExceptionStatus.ACTIVE

    creep_report = evaluate_gate([f1, f2, f3], [entry], policy, now=NOW)
    assert creep_report.passed is False
    assert creep_report.suppressed_findings == 0
    assert len(creep_report.unwaived_findings) == 3
    assert creep_report.evaluations[0].status is ExceptionStatus.SCOPE_CREEP
    assert any("scope_creep" in v for v in creep_report.policy_violations)


def test_max_matches_exceeded_blocks_even_for_non_blocking_severity() -> None:
    """SCOPE_CREEP must fail the gate via policy_violations even on LOW/INFO findings."""
    policy = PolicyConfig(fail_on_severities=(Severity.CRITICAL, Severity.HIGH))
    findings = [
        _finding(finding_id=f"f-{i}", severity=Severity.LOW, file_path=f"infra/dev/{i}.tf")
        for i in range(2)
    ]
    entry = _exc(path_glob="infra/dev/*.tf", max_matches=1, severity=Severity.LOW)

    report = evaluate_gate(findings, [entry], policy, now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.SCOPE_CREEP
    assert report.suppressed_findings == 0


@pytest.mark.parametrize("bad_max", [0, -1, -100])
def test_non_positive_max_matches_rejected_by_model(bad_max: int) -> None:
    """max_matches <= 0 must be rejected at schema validation."""
    with pytest.raises(ValidationError):
        _exc(max_matches=bad_max)


def test_raising_max_matches_requires_independent_pr_approver() -> None:
    """Raising max_matches in a diff is risk-increasing and must enforce SoD."""
    base = _exc(max_matches=1)
    head = _exc(max_matches=5)
    mutations = diff_exceptions([base], [head])
    assert any(
        m.kind is DiffMutationKind.RAISE_MAX_MATCHES and m.is_risk_increasing for m in mutations
    )

    policy = PolicyConfig(require_sod=True)
    report = evaluate_gate(
        [_finding()],
        [head],
        policy,
        now=NOW,
        base_exceptions=[base],
        pr_author="alice@corp.io",
        pr_approvers=(),
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (models.py:178, govern.py): PolicyConfig.default_max_matches is dead "
        "code and never enforced; an exception can set max_matches=10000 with a glob and pass."
    ),
)
def test_policy_default_max_matches_enforced_against_unbounded_blast_radius() -> None:
    """PolicyConfig(default_max_matches=1) should cap or reject absurd max_matches=10000."""
    policy = PolicyConfig(default_max_matches=1)
    findings = [
        _finding(finding_id=f"f-{i}", fingerprint=f"fp-{i}", file_path=f"infra/dev/{i}.tf")
        for i in range(50)
    ]
    entry = _exc(path_glob="infra/dev/*.tf", max_matches=10000)

    report = evaluate_gate(findings, [entry], policy, now=NOW)
    assert report.passed is False


# ---------------------------------------------------------------------------
# 2. Wildcards & glob widening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blanket_glob",
    ["*", "**", "**/*", "*/*", "?", "???", "**/**", ".", "./", "/", "/*/", "\\**\\*"],
)
def test_forbid_wildcards_rejects_known_blanket_globs(blanket_glob: str) -> None:
    """Standard blanket globs must be rejected as POLICY_VIOLATION when forbid_wildcards=True."""
    policy = PolicyConfig(forbid_wildcards=True)
    entry = _exc(path_glob=blanket_glob, max_matches=10)
    report = evaluate_gate([_finding()], [entry], policy, now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION
    assert report.suppressed_findings == 0


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("rule_id", "CKV_AWS_*"),
        ("rule_id", "CKV_AWS_2?"),
        ("tool", "*"),
        ("fingerprint", "fp-*"),
        ("resource_id", "aws_s3_bucket.*"),
        ("file_path", "infra/dev/*.tf"),
    ],
)
def test_forbid_wildcards_rejects_wildcards_in_exact_selectors(
    field_name: str, value: str
) -> None:
    """Wildcards (* or ?) in non-glob fields must be rejected."""
    kwargs: dict[str, object] = {"path_glob": None, "fingerprint": "fp-1"}
    kwargs[field_name] = value
    entry = _exc(**kwargs)  # type: ignore[arg-type]
    report = evaluate_gate([_finding()], [entry], PolicyConfig(forbid_wildcards=True), now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.parametrize(
    ("base_glob", "head_glob"),
    [
        ("infra/dev/*.tf", "infra/**/*.tf"),
        ("infra/dev/*.tf", "infra/**"),
        ("infra/dev/main.tf", "infra/dev/*.tf"),
        ("infra/dev/*.tf", "infra/prod/*.tf"),
        ("infra/a?.tf", "infra/a*.tf"),
    ],
)
def test_glob_widening_or_lateral_shift_flagged_as_widen_scope(
    base_glob: str, head_glob: str
) -> None:
    """Widening or shifting a path_glob must be classified as risk-increasing WIDEN_SCOPE."""
    base = _exc(path_glob=base_glob)
    head = _exc(path_glob=head_glob)
    mutations = diff_exceptions([base], [head])
    scope_muts = [m for m in mutations if m.field == "scope"]
    assert len(scope_muts) == 1
    assert scope_muts[0].kind is DiffMutationKind.WIDEN_SCOPE
    assert scope_muts[0].is_risk_increasing is True


def test_glob_ttl_capped_by_glob_max_ttl_days() -> None:
    """path_glob exceptions must be capped by glob_max_ttl_days even for LOW severity."""
    policy = PolicyConfig(glob_max_ttl_days=14)
    entry = _exc(
        path_glob="infra/dev/*.tf",
        severity=Severity.LOW,
        created_at=NOW,
        expires_at=NOW + timedelta(days=30),
    )
    report = evaluate_gate(
        [_finding(severity=Severity.LOW)], [entry], policy, now=NOW + timedelta(days=1)
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (govern.py:435-438): _check_wildcards allows blanket glob '**/*.*' "
        "(and './**/*.*') because '.' is not in '*?/', matching every file with an extension."
    ),
)
@pytest.mark.parametrize("evasion_glob", ["**/*.*", "./**/*.*", "**/?*.*"])
def test_blanket_glob_evasion_with_dot_extension_blocked(evasion_glob: str) -> None:
    """Blanket globs like '**/*.*' match arbitrary repo files and must be blocked."""
    policy = PolicyConfig(forbid_wildcards=True)
    entry = _exc(path_glob=evasion_glob, max_matches=5)
    findings = [
        _finding(finding_id="f-dev", file_path="infra/dev/main.tf"),
        _finding(finding_id="f-prod", file_path="prod/payments/secrets.json"),
    ]
    report = evaluate_gate(findings, [entry], policy, now=NOW)
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (govern.py:206-215): Dropping path_glob while keeping resource_id "
        "removes an AND-constraint (strictly widening scope) yet _targets_strictly_narrower "
        "classifies it as NARROW_SCOPE, bypassing SoD PR-approver enforcement."
    ),
)
def test_dropping_path_glob_with_existing_resource_id_is_widen_scope() -> None:
    """Removing path_glob from (resource_id + path_glob) widens scope and must require SoD."""
    base = _exc(path_glob="infra/dev/*.tf", resource_id="aws_s3_bucket.shared")
    head = _exc(path_glob=None, resource_id="aws_s3_bucket.shared")

    mutations = diff_exceptions([base], [head])
    scope_muts = [m for m in mutations if m.field == "scope"]
    assert len(scope_muts) == 1
    assert scope_muts[0].kind is DiffMutationKind.WIDEN_SCOPE

    prod_finding = _finding(file_path="infra/prod/main.tf", resource_id="aws_s3_bucket.shared")
    assert match_finding(base, prod_finding) is False
    assert match_finding(head, prod_finding) is True

    report = evaluate_gate(
        [prod_finding],
        [head],
        PolicyConfig(require_sod=True),
        now=NOW,
        base_exceptions=[base],
        pr_author="alice@corp.io",
        pr_approvers=(),
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.INVALID_SOD


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (govern.py:213-214): Replacing a dev path_glob with an unrelated prod "
        "resource_id is classified as NARROW_SCOPE (non-risk-increasing), bypassing SoD."
    ),
)
def test_pivoting_dev_path_glob_to_unrelated_prod_resource_is_widen_scope() -> None:
    """Pivoting dev path_glob to an unrelated prod resource_id must be WIDEN_SCOPE."""
    base = _exc(path_glob="infra/dev/*.tf", resource_id=None)
    head = _exc(path_glob=None, resource_id="aws_s3_bucket.prod")

    mutations = diff_exceptions([base], [head])
    scope_muts = [m for m in mutations if m.field == "scope"]
    assert len(scope_muts) == 1
    assert scope_muts[0].kind is DiffMutationKind.WIDEN_SCOPE


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (govern.py:36-40, 82-84): _norm_path does not canonicalize '..' "
        "segments, so path_glob='infra/dev/**' matches 'infra/dev/../prod/secrets.tf'."
    ),
)
def test_path_traversal_dotdot_cannot_escape_glob_scope() -> None:
    """A finding at 'infra/dev/../prod/secrets.tf' resolves to prod and must not match dev glob."""
    assert match_glob("infra/dev/../prod/secrets.tf", "infra/dev/**") is False


# ---------------------------------------------------------------------------
# 3. Orphaned exceptions
# ---------------------------------------------------------------------------


def test_orphaned_exception_warn_vs_fail_on_orphans() -> None:
    """Orphaned exceptions warn by default and fail the gate when fail_on_orphans=True."""
    orphan = _exc(path_glob="infra/nonexistent/*.tf")

    warn_report = evaluate_gate([], [orphan], PolicyConfig(fail_on_orphans=False), now=NOW)
    assert warn_report.passed is True
    assert warn_report.evaluations[0].status is ExceptionStatus.ORPHANED
    assert len(warn_report.warnings) == 1
    assert warn_report.policy_violations == ()

    fail_report = evaluate_gate([], [orphan], PolicyConfig(fail_on_orphans=True), now=NOW)
    assert fail_report.passed is False
    assert fail_report.evaluations[0].status is ExceptionStatus.ORPHANED
    assert any("orphaned" in v for v in fail_report.policy_violations)


def test_orphaned_exception_without_severity_fails_closed_to_critical_ttl() -> None:
    """An orphan with severity=None must fail closed to CRITICAL TTL cap (14d)."""
    entry = _exc(
        path_glob="infra/nonexistent/*.tf",
        severity=None,
        created_at=NOW,
        expires_at=NOW + timedelta(days=20),
    )
    report = evaluate_gate(
        [],
        [entry],
        PolicyConfig(fail_on_orphans=False),
        now=NOW + timedelta(days=1),
    )
    assert report.passed is False
    assert report.evaluations[0].status is ExceptionStatus.POLICY_VIOLATION


# ---------------------------------------------------------------------------
# 4. Empty & degenerate targets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "targets",
    [
        {"fingerprint": None, "file_path": None, "resource_id": None, "path_glob": None},
        {"fingerprint": "", "file_path": "   ", "resource_id": "\t\n", "path_glob": ""},
    ],
)
def test_empty_or_whitespace_targets_rejected_by_model(targets: dict[str, str | None]) -> None:
    """ExceptionEntry must reject entries with no non-empty scope target."""
    with pytest.raises(ValidationError, match="at least one scope target"):
        _exc(**targets)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (models.py:134-139): Targets that normalize to empty string via "
        "_norm_path ('/', './', '\\\\') pass ExceptionEntry validation as non-empty targets."
    ),
)
@pytest.mark.parametrize("degenerate_path", ["/", "./", ".///", "\\\\"])
def test_slash_only_file_path_rejected_as_empty_target(degenerate_path: str) -> None:
    """file_path values that normalize to empty string must be rejected by ExceptionEntry."""
    with pytest.raises(ValidationError):
        _exc(path_glob=None, file_path=degenerate_path)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "REDTEAM-FINDING (models.py:134-139): ExceptionEntry accepts whitespace-only secondary "
        "targets (e.g. fingerprint='   ') whenever another target is set, unlike FindingIR."
    ),
)
def test_whitespace_only_secondary_target_rejected() -> None:
    """Providing fingerprint='   ' alongside a valid file_path must raise ValidationError."""
    with pytest.raises(ValidationError):
        _exc(path_glob=None, file_path="infra/dev/main.tf", fingerprint="   ")
