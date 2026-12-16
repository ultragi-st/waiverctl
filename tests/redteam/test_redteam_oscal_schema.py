"""Red-team adversarial test suite for waiverctl OSCAL 1.1.2 exporter & schema validator.

Targets:
1. Invalid UUIDs (regex newline bypass, unvalidated nested UUID fields, _det_uuid delimiter collision)
2. Missing milestones (schema gaps on deviation-approved risks, empty tasks, missing timing/due-date)
3. Expired vs active POA&M status (stale/forged active eval past expiry, POAM/risk status mismatch, aliasing)
4. jsonschema & OSCAL 1.1.2 strictness (RFC 3339 timestamps, additionalProperties, empty arrays, facet URI)
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import jsonschema
import pytest

from waiverctl.export_oscal import build_oscal_bundle, validate_oscal_bundle
from waiverctl.models import (
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    RenewalEntry,
    Severity,
)

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=UTC)


def _mk_finding(
    finding_id: str = "f-001",
    *,
    tool: str = "checkov",
    rule_id: str = "CKV_AWS_18",
    severity: Severity = Severity.HIGH,
    fingerprint: str = "fp-001",
    controls: tuple[str, ...] = ("CC6.1", "AU-2"),
) -> FindingIR:
    return FindingIR(
        finding_id=finding_id,
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        message=f"Finding {finding_id} for {rule_id}",
        fingerprint=fingerprint,
        file_path="infra/main.tf",
        start_line=10,
        controls=controls,
    )


def _mk_exception(
    exc_id: str = "EXC-001",
    *,
    rule_id: str = "CKV_AWS_18",
    fingerprint: str = "fp-001",
    created_at: datetime = NOW - timedelta(days=10),
    expires_at: datetime = NOW + timedelta(days=20),
    compensating_control: str = "CloudTrail data events enabled",
    ticket: str = "SEC-101",
    renewals: tuple[RenewalEntry, ...] = (),
) -> ExceptionEntry:
    return ExceptionEntry(
        id=exc_id,
        rule_id=rule_id,
        tool="checkov",
        fingerprint=fingerprint,
        requester="alice",
        approver="bob",
        created_at=created_at,
        expires_at=expires_at,
        justification="Approved temporary deviation",
        compensating_control=compensating_control,
        ticket=ticket,
        controls=("CC6.1",),
        renewals=renewals,
    )


def _mk_active_bundle() -> dict[str, Any]:
    finding = _mk_finding()
    exc = _mk_exception()
    report = GateReport(
        evaluated_at=NOW,
        passed=True,
        total_findings=1,
        suppressed_findings=1,
        unwaived_findings=(),
        evaluations=(
            ExceptionEvaluation(
                exception_id=exc.id,
                status=ExceptionStatus.ACTIVE,
                matched_finding_ids=(finding.finding_id,),
                days_remaining=20,
                sod_verified=True,
                signature_verified=True,
            ),
        ),
    )
    return build_oscal_bundle(report, [finding], [exc], system_name="redteam-sys")


# ---------------------------------------------------------------------------
# 1. Invalid UUIDs
# ---------------------------------------------------------------------------


class TestRedTeamInvalidUUIDs:
    @pytest.mark.parametrize(
        "bad_uuid",
        [
            "not-a-uuid",
            "00000000-0000-0000-0000-000000000000",  # Nil UUID
            "550e8400-e29b-11d4-a716-446655440000",  # UUIDv1 (OSCAL requires v4/v5)
            "550e8400-e29b-31d4-a716-446655440000",  # UUIDv3
            "550e8400-e29b-41d4-0716-446655440000",  # Invalid RFC 4122 variant nibble
            "550e8400-e29b-41d4-c716-446655440000",  # Reserved variant nibble
            "550e8400-e29b-41d4-a716-446655440000\n",  # Trailing newline regex '$' bypass
        ],
    )
    def test_top_level_invalid_uuid_rejected(self, bad_uuid: str) -> None:
        bundle = _mk_active_bundle()
        bundle["poam"]["plan-of-action-and-milestones"]["uuid"] = bad_uuid
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bundle)

    @pytest.mark.parametrize(
        ("label", "mutator"),
        [
            (
                "metadata.parties[0].uuid",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["metadata"]["parties"][
                    0
                ].__setitem__("uuid", "not-a-uuid"),
            ),
            (
                "risk.characterizations.actor-uuid",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0][
                    "characterizations"
                ][0]["origin"]["actors"][0].__setitem__("actor-uuid", "not-a-uuid"),
            ),
            (
                "risk.mitigating-factors[0].uuid",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0][
                    "mitigating-factors"
                ][0].__setitem__("uuid", "not-a-uuid"),
            ),
            (
                "risk.risk-log.entries[0].uuid",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0]["risk-log"][
                    "entries"
                ][0].__setitem__("uuid", "not-a-uuid"),
            ),
            (
                "finding.related-observations.observation-uuid",
                lambda b: b["assessment-results"]["assessment-results"]["results"][0]["findings"][
                    0
                ]["related-observations"][0].__setitem__("observation-uuid", "not-a-uuid"),
            ),
            (
                "poam-item.related-risks.risk-uuid",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["poam-items"][0][
                    "related-risks"
                ][0].__setitem__("risk-uuid", "not-a-uuid"),
            ),
            (
                "poam.system-id.id (declared RFC 4122)",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["system-id"].__setitem__(
                    "id", "not-a-uuid"
                ),
            ),
        ],
    )
    def test_nested_invalid_uuids_rejected_by_validator(
        self, label: str, mutator: Any
    ) -> None:
        bundle = _mk_active_bundle()
        mutator(bundle)
        with pytest.raises(
            jsonschema.ValidationError,
            match=".",
        ):
            validate_oscal_bundle(bundle)

    def test_det_uuid_delimiter_collision_must_not_duplicate_risk_or_poam_uuids(self) -> None:
        """Pipe delimiter in _det_uuid('|'.join(parts)) allows ('f1|a', 'b') == ('f1', 'a|b')."""
        f1 = _mk_finding(finding_id="f1|a", fingerprint="fp-1")
        f2 = _mk_finding(finding_id="f1", fingerprint="fp-2")
        e1 = _mk_exception(exc_id="b", fingerprint="fp-1")
        e2 = _mk_exception(exc_id="a|b", fingerprint="fp-2")
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=2,
            suppressed_findings=2,
            unwaived_findings=(),
            evaluations=(
                ExceptionEvaluation(
                    exception_id=e1.id,
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(f1.finding_id,),
                    days_remaining=20,
                    sod_verified=True,
                ),
                ExceptionEvaluation(
                    exception_id=e2.id,
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(f2.finding_id,),
                    days_remaining=20,
                    sod_verified=True,
                ),
            ),
        )
        bundle = build_oscal_bundle(report, [f1, f2], [e1, e2])
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        risk_uuids = [r["uuid"] for r in poam["risks"]]
        poam_uuids = [p["uuid"] for p in poam["poam-items"]]
        assert len(risk_uuids) == len(set(risk_uuids)), (
            f"Duplicate risk UUIDs caused by _det_uuid '|' delimiter collision: {risk_uuids}"
        )
        assert len(poam_uuids) == len(set(poam_uuids)), (
            f"Duplicate POA&M item UUIDs caused by _det_uuid '|' delimiter collision: {poam_uuids}"
        )


# ---------------------------------------------------------------------------
# 2. Missing Milestones
# ---------------------------------------------------------------------------


class TestRedTeamMissingMilestones:
    def test_active_waiver_with_renewal_emits_milestone_matching_effective_expiry(self) -> None:
        finding = _mk_finding()
        renewed_expiry = NOW + timedelta(days=45)
        exc = _mk_exception(
            renewals=(
                RenewalEntry(
                    renewed_at=NOW - timedelta(days=1),
                    previous_expires_at=NOW + timedelta(days=20),
                    new_expires_at=renewed_expiry,
                    requester="alice",
                    approver="bob",
                    reason="Extended remediation window",
                ),
            )
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            evaluations=(
                ExceptionEvaluation(
                    exception_id=exc.id,
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(finding.finding_id,),
                    days_remaining=45,
                    sod_verified=True,
                ),
            ),
        )
        bundle = build_oscal_bundle(report, [finding], [exc])
        validate_oscal_bundle(bundle)
        risk = bundle["poam"]["plan-of-action-and-milestones"]["risks"][0]
        assert risk["deadline"] == renewed_expiry.isoformat()
        task = risk["remediations"][0]["tasks"][0]
        assert task["type"] == "milestone"
        assert task["timing"]["within-date-range"]["end"] == renewed_expiry.isoformat()

    @pytest.mark.parametrize(
        ("label", "mutator"),
        [
            (
                "missing remediations on deviation-approved risk",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0].pop(
                    "remediations"
                ),
            ),
            (
                "empty remediation tasks array",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0]["remediations"][
                    0
                ].__setitem__("tasks", []),
            ),
            (
                "milestone task missing timing",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0]["remediations"][
                    0
                ]["tasks"][0].pop("timing"),
            ),
            (
                "missing deadline on deviation-approved risk",
                lambda b: b["poam"]["plan-of-action-and-milestones"]["risks"][0].pop("deadline"),
            ),
            (
                "waived poam-item missing milestone-due-date and related-risks",
                lambda b: (
                    b["poam"]["plan-of-action-and-milestones"]["poam-items"][0].pop(
                        "related-risks"
                    ),
                    b["poam"]["plan-of-action-and-milestones"]["poam-items"][0].__setitem__(
                        "props", [{"name": "status", "value": "deviation-approved"}]
                    ),
                ),
            ),
        ],
    )
    def test_missing_milestone_fields_rejected_by_validator(
        self, label: str, mutator: Any
    ) -> None:
        bundle = _mk_active_bundle()
        mutator(bundle)
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bundle)


# ---------------------------------------------------------------------------
# 3. Expired vs Active POA&M Status
# ---------------------------------------------------------------------------


class TestRedTeamExpiredVsActivePoamStatus:
    @pytest.mark.parametrize(
        "status",
        [
            ExceptionStatus.EXPIRED,
            ExceptionStatus.INVALID_SOD,
            ExceptionStatus.SCOPE_CREEP,
            ExceptionStatus.POLICY_VIOLATION,
        ],
    )
    def test_non_suppressing_statuses_always_emit_open_risk_and_poam(
        self, status: ExceptionStatus
    ) -> None:
        finding = _mk_finding()
        exc = _mk_exception(
            created_at=NOW - timedelta(days=30),
            expires_at=NOW - timedelta(days=1),
        )
        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(finding,),
            evaluations=(
                ExceptionEvaluation(
                    exception_id=exc.id,
                    status=status,
                    matched_finding_ids=(finding.finding_id,),
                    reasons=(f"forced {status.value}",),
                    sod_verified=False,
                ),
            ),
        )
        bundle = build_oscal_bundle(report, [finding], [exc])
        validate_oscal_bundle(bundle)

        ar_finding = bundle["assessment-results"]["assessment-results"]["results"][0]["findings"][0]
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        risk = poam["risks"][0]
        poam_item = poam["poam-items"][0]
        props = {p["name"]: p["value"] for p in poam_item["props"]}

        assert risk["status"] == "open"
        assert ar_finding["target"]["status"]["state"] == "not-satisfied"
        assert poam_item["title"].startswith("[OPEN]")
        assert props["status"] == "open"
        assert props["invalid-exception-status"] == status.value
        assert "milestone-due-date" not in props

    def test_active_evaluation_without_matching_exception_entry_degrades_to_open(self) -> None:
        finding = _mk_finding()
        report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            evaluations=(
                ExceptionEvaluation(
                    exception_id="EXC-GHOST",
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(finding.finding_id,),
                    days_remaining=10,
                    sod_verified=True,
                ),
            ),
        )
        bundle = build_oscal_bundle(report, [finding], [])
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        assert poam["risks"][0]["status"] == "open"
        assert poam["poam-items"][0]["title"].startswith("[OPEN]")

    def test_stale_active_evaluation_past_effective_expiry_must_not_emit_deviation_approved(
        self,
    ) -> None:
        """If GateReport claims ACTIVE but exc.effective_expires_at <= report.evaluated_at,
        exporter must not emit a deviation-approved risk or satisfied finding."""
        finding = _mk_finding()
        expired_exc = _mk_exception(
            created_at=NOW - timedelta(days=30),
            expires_at=NOW - timedelta(seconds=1),
        )
        forged_report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=1,
            suppressed_findings=1,
            evaluations=(
                ExceptionEvaluation(
                    exception_id=expired_exc.id,
                    status=ExceptionStatus.ACTIVE,
                    matched_finding_ids=(finding.finding_id,),
                    days_remaining=0,
                    sod_verified=True,
                ),
            ),
        )
        bundle = build_oscal_bundle(forged_report, [finding], [expired_exc])
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        assert poam["risks"][0]["status"] == "open", (
            "Exporter blindly trusted ACTIVE status for an exception expired before evaluated_at"
        )

    def test_poam_status_contradicting_referenced_risk_rejected(self) -> None:
        """Validator must reject a POA&M item claiming deviation-approved while its risk is open."""
        bundle = copy.deepcopy(_mk_active_bundle())
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        poam["risks"][0]["status"] = "open"
        # POA&M item still claims status=deviation-approved and points to that open risk.
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bundle)

    def test_ar_and_poam_do_not_share_mutable_risk_or_observation_references(self) -> None:
        """Mutating the POA&M document must not silently mutate assessment-results."""
        bundle = _mk_active_bundle()
        ar_risks = bundle["assessment-results"]["assessment-results"]["results"][0]["risks"]
        poam_risks = bundle["poam"]["plan-of-action-and-milestones"]["risks"]
        poam_risks[0]["status"] = "closed"
        assert ar_risks[0]["status"] == "deviation-approved", (
            "assessment-results and poam share mutable risk list/dict references"
        )


# ---------------------------------------------------------------------------
# 4. jsonschema Validation & OSCAL 1.1.2 Strictness
# ---------------------------------------------------------------------------


class TestRedTeamJsonSchemaStrictness:
    def test_schema_rejects_bad_version_risk_status_and_observation_method(self) -> None:
        b1 = _mk_active_bundle()
        b1["poam"]["plan-of-action-and-milestones"]["metadata"]["oscal-version"] = "1.0.4"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(b1)

        b2 = _mk_active_bundle()
        b2["poam"]["plan-of-action-and-milestones"]["risks"][0]["status"] = "waived"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(b2)

        b3 = _mk_active_bundle()
        b3["poam"]["plan-of-action-and-milestones"]["observations"][0]["methods"] = ["MAGIC"]
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(b3)

    def test_schema_rejects_non_rfc3339_timestamps(self) -> None:
        bundle = _mk_active_bundle()
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        poam["metadata"]["last-modified"] = "not-a-timestamp"
        poam["observations"][0]["collected"] = "yesterday"
        poam["risks"][0]["deadline"] = "2026-99-99T99:99:99"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bundle)

    def test_schema_rejects_spoofed_additional_properties_on_nested_objects(self) -> None:
        bundle = _mk_active_bundle()
        poam = bundle["poam"]["plan-of-action-and-milestones"]
        poam["metadata"]["spoofed-ciso-signoff"] = True
        poam["risks"][0]["bypass-flag"] = "injected"
        poam["poam-items"][0]["extra-untracked"] = "injected"
        with pytest.raises(jsonschema.ValidationError):
            validate_oscal_bundle(bundle)

    def test_empty_findings_must_not_emit_empty_arrays_forbidden_by_oscal_1_1_2(self) -> None:
        """Official NIST OSCAL 1.1.2 JSON schema enforces minItems: 1 on observations/findings/risks/poam-items."""
        empty_report = GateReport(
            evaluated_at=NOW,
            passed=True,
            total_findings=0,
            suppressed_findings=0,
        )
        bundle = build_oscal_bundle(empty_report, [], [])
        result_obj = bundle["assessment-results"]["assessment-results"]["results"][0]
        poam = bundle["poam"]["plan-of-action-and-milestones"]

        for key in ("observations", "findings", "risks"):
            if key in result_obj:
                assert len(result_obj[key]) >= 1, (
                    f"assessment-results.results[0].{key} emitted empty list [] (violates OSCAL 1.1.2 minItems: 1)"
                )
        for key in ("observations", "risks", "poam-items"):
            if key in poam:
                assert len(poam[key]) >= 1, (
                    f"poam.{key} emitted empty list [] (violates OSCAL 1.1.2 minItems: 1)"
                )

    def test_tool_name_with_spaces_emits_valid_uri_for_facet_system(self) -> None:
        finding = _mk_finding(tool="My Custom Scanner v1")
        report = GateReport(
            evaluated_at=NOW,
            passed=False,
            total_findings=1,
            suppressed_findings=0,
            unwaived_findings=(finding,),
        )
        bundle = build_oscal_bundle(report, [finding], [])
        facets = bundle["poam"]["plan-of-action-and-milestones"]["risks"][0]["characterizations"][
            0
        ]["facets"]
        rule_facet = next(f for f in facets if f["name"] == "rule-id")
        uri = rule_facet["system"]
        parsed = urlsplit(uri)
        assert parsed.scheme == "https" and " " not in uri, (
            f"Unescaped whitespace in OSCAL facet system URI: {uri!r}"
        )
