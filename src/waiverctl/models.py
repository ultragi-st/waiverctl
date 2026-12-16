"""Frozen Pydantic v2 data contracts for waiverctl."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    model_validator,
)


def _require_utc(value: datetime) -> datetime:
    """Enforce timezone-aware datetimes and normalize to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware (UTC required)")
    return value.astimezone(UTC)


def _require_non_empty(value: str) -> str:
    """Reject empty or whitespace-only strings."""
    if not value.strip():
        raise ValueError("value must be a non-empty string")
    return value


def _to_dict(value: Any) -> Any:
    """Convert MappingProxyType inputs to plain dicts for Pydantic validation."""
    if isinstance(value, MappingProxyType):
        return {k: _thaw_value(v) for k, v in value.items()}
    return value


def _freeze_value(value: Any) -> Any:
    """Recursively freeze nested mappings and lists inside immutable model fields."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(v) for v in value)
    return value


def _thaw_value(value: Any) -> Any:
    """Recursively convert frozen mappings/tuples back to JSON-serializable containers."""
    if isinstance(value, Mapping):
        return {k: _thaw_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_value(v) for v in value]
    return value


def _freeze_ttl_map(value: Mapping[Severity, int]) -> Mapping[Severity, int]:
    return MappingProxyType(dict(value))


def _freeze_metadata_map(value: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})


def _deepcopy_safe(value: Any) -> Any:
    """Deep-copy a field value, handling MappingProxyType which cannot be pickled/copied."""
    if isinstance(value, MappingProxyType):
        return copy.deepcopy(_thaw_value(value))
    if isinstance(value, _FrozenModel):
        return value.model_copy(deep=True)
    if isinstance(value, tuple):
        return tuple(_deepcopy_safe(item) for item in value)
    return copy.deepcopy(value)


def _normalize_path_target(path: str) -> str:
    """Normalize a path target and strip empty/dot-only segments for emptiness checks."""
    normalized = path.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.strip("/")
    segments = [seg for seg in normalized.split("/") if seg and seg != "."]
    return "/".join(segments)


UtcDatetime = Annotated[datetime, AfterValidator(_require_utc)]
NonEmptyStr = Annotated[str, AfterValidator(_require_non_empty)]


class _FrozenModel(BaseModel):
    """Base contract for immutable, strict waiverctl models."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        """Return a copy while re-running all field/model validators and extra='forbid'."""
        data: dict[str, Any] = {name: getattr(self, name) for name in type(self).model_fields}
        if update:
            data.update(update)
        if deep:
            data = {k: _deepcopy_safe(v) for k, v in data.items()}
        return type(self).model_validate(data)


class Severity(StrEnum):
    """Normalized finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric severity rank (higher is more severe)."""
        return _SEVERITY_RANK[self]

    def is_at_least(self, minimum: Severity) -> bool:
        """Return True if this severity meets or exceeds ``minimum``."""
        return self.rank >= minimum.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


FrozenMetadata = Annotated[
    Mapping[str, Any],
    BeforeValidator(_to_dict),
    AfterValidator(_freeze_metadata_map),
    PlainSerializer(_thaw_value, return_type=dict[str, Any]),
]


def _empty_metadata() -> Mapping[str, Any]:
    return MappingProxyType({})


class FindingIR(_FrozenModel):
    """Canonical scanner-agnostic finding intermediate representation."""

    finding_id: NonEmptyStr
    tool: NonEmptyStr
    rule_id: NonEmptyStr
    severity: Severity
    message: NonEmptyStr
    fingerprint: NonEmptyStr
    file_path: str | None = None
    start_line: int | None = Field(default=None, ge=1)
    resource_id: str | None = None
    controls: tuple[NonEmptyStr, ...] = ()
    metadata: FrozenMetadata = Field(default_factory=_empty_metadata)

    @model_validator(mode="after")
    def _validate_optional_identifiers(self) -> FindingIR:
        if self.file_path is not None and not self.file_path.strip():
            raise ValueError("file_path cannot be empty when provided")
        if self.resource_id is not None and not self.resource_id.strip():
            raise ValueError("resource_id cannot be empty when provided")
        return self


class RenewalEntry(_FrozenModel):
    """Immutable audit record for an exception TTL renewal."""

    renewed_at: UtcDatetime
    previous_expires_at: UtcDatetime
    new_expires_at: UtcDatetime
    requester: NonEmptyStr
    approver: NonEmptyStr
    reason: NonEmptyStr
    ticket: str | None = None
    signature_ref: str | None = None

    @model_validator(mode="after")
    def _validate_renewal_window(self) -> RenewalEntry:
        if self.new_expires_at <= self.previous_expires_at:
            raise ValueError("new_expires_at must be strictly after previous_expires_at")
        return self


class ExceptionEntry(_FrozenModel):
    """Declarative risk-acceptance / waiver entry."""

    id: NonEmptyStr
    rule_id: NonEmptyStr
    requester: NonEmptyStr
    created_at: UtcDatetime
    expires_at: UtcDatetime
    justification: NonEmptyStr
    tool: str | None = None
    fingerprint: str | None = None
    file_path: str | None = None
    resource_id: str | None = None
    path_glob: str | None = None
    max_matches: int = Field(default=1, ge=1)
    severity: Severity | None = None
    approver: str | None = None
    compensating_control: str = ""
    ticket: str = ""
    controls: tuple[NonEmptyStr, ...] = ()
    renewals: tuple[RenewalEntry, ...] = ()
    signature_ref: str | None = None

    @model_validator(mode="after")
    def _validate_entry(self) -> ExceptionEntry:
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be strictly after created_at")

        named_targets = (
            ("fingerprint", self.fingerprint, False),
            ("file_path", self.file_path, True),
            ("resource_id", self.resource_id, False),
            ("path_glob", self.path_glob, True),
        )
        has_valid_target = False
        invalid_target_errors: list[str] = []
        for field_name, value, is_path in named_targets:
            if value is None:
                continue
            if not value.strip():
                invalid_target_errors.append(f"{field_name} cannot be empty when provided")
            elif is_path and not _normalize_path_target(value):
                invalid_target_errors.append(
                    f"{field_name} cannot be a slash/dot-only path when provided"
                )
            else:
                has_valid_target = True

        if not has_valid_target:
            raise ValueError(
                "at least one scope target (fingerprint, file_path, resource_id, or path_glob) "
                "must be specified"
            )
        if invalid_target_errors:
            raise ValueError("; ".join(invalid_target_errors))

        expected_previous = self.expires_at
        for idx, renewal in enumerate(self.renewals, start=1):
            if renewal.previous_expires_at != expected_previous:
                raise ValueError(
                    f"renewal #{idx} previous_expires_at must equal prior expiration "
                    f"({expected_previous.isoformat()}), got "
                    f"{renewal.previous_expires_at.isoformat()}"
                )
            if renewal.renewed_at > renewal.new_expires_at:
                raise ValueError(
                    f"renewal #{idx} renewed_at must be on or before new_expires_at"
                )
            expected_previous = renewal.new_expires_at

        return self

    @property
    def effective_expires_at(self) -> datetime:
        """Latest expiration timestamp accounting for any renewals."""
        if not self.renewals:
            return self.expires_at
        return max(self.expires_at, *(r.new_expires_at for r in self.renewals))

    @property
    def renewal_count(self) -> int:
        """Number of recorded renewals."""
        return len(self.renewals)


FrozenTTLMap = Annotated[
    Mapping[Severity, int],
    BeforeValidator(_to_dict),
    AfterValidator(_freeze_ttl_map),
    PlainSerializer(lambda v: dict(v), return_type=dict[Severity, int]),
]


def _default_max_ttl_days() -> Mapping[Severity, int]:
    return MappingProxyType(
        {
            Severity.CRITICAL: 14,
            Severity.HIGH: 30,
            Severity.MEDIUM: 90,
            Severity.LOW: 180,
            Severity.INFO: 365,
        }
    )


class PolicyConfig(_FrozenModel):
    """Governance guardrails for exception lifecycle and SoD verification."""

    max_ttl_days: FrozenTTLMap = Field(default_factory=_default_max_ttl_days)
    glob_max_ttl_days: int = Field(default=30, ge=1)
    expiring_soon_days: int = Field(default=7, ge=0)
    max_renewals: int = Field(default=2, ge=0)
    require_sod: bool = True
    require_signature: bool = False
    allowed_approvers: tuple[NonEmptyStr, ...] = ()
    require_compensating_control: bool = True
    require_ticket: bool = True
    forbid_wildcards: bool = True
    default_max_matches: int = Field(default=1, ge=1)
    fail_on_orphans: bool = False
    fail_on_severities: tuple[Severity, ...] = (Severity.CRITICAL, Severity.HIGH)

    @model_validator(mode="after")
    def _validate_ttls(self) -> PolicyConfig:
        for sev, days in self.max_ttl_days.items():
            if days < 1:
                raise ValueError(f"max_ttl_days[{sev.value}] must be >= 1, got {days}")
        return self


class DiffMutationKind(StrEnum):
    """Semantic classification of a Git diff mutation on an exception entry."""

    ADD = "add"
    REMOVE = "remove"
    EXTEND_TTL = "extend_ttl"
    SHORTEN_TTL = "shorten_ttl"
    WIDEN_SCOPE = "widen_scope"
    NARROW_SCOPE = "narrow_scope"
    RAISE_MAX_MATCHES = "raise_max_matches"
    LOWER_MAX_MATCHES = "lower_max_matches"
    UPDATE_METADATA = "update_metadata"

    @property
    def is_risk_increasing(self) -> bool:
        """Return True if this mutation expands risk exposure and requires SoD review."""
        return self in _RISK_INCREASING_MUTATIONS


_RISK_INCREASING_MUTATIONS: frozenset[DiffMutationKind] = frozenset(
    {
        DiffMutationKind.ADD,
        DiffMutationKind.EXTEND_TTL,
        DiffMutationKind.WIDEN_SCOPE,
        DiffMutationKind.RAISE_MAX_MATCHES,
    }
)


class DiffMutation(_FrozenModel):
    """Single semantic change detected in an exceptions file diff."""

    exception_id: NonEmptyStr
    kind: DiffMutationKind
    field: str | None = None
    before: str | None = None
    after: str | None = None
    summary: str = ""

    @property
    def is_risk_increasing(self) -> bool:
        """Return True if this mutation requires SoD approval."""
        return self.kind.is_risk_increasing


class ExceptionStatus(StrEnum):
    """Governance evaluation status of an exception entry."""

    ACTIVE = "active"
    EXPIRING_SOON = "expiring_soon"
    EXPIRED = "expired"
    ORPHANED = "orphaned"
    INVALID_SOD = "invalid_sod"
    SCOPE_CREEP = "scope_creep"
    POLICY_VIOLATION = "policy_violation"

    @property
    def is_valid_for_suppression(self) -> bool:
        """Return True only when the waiver is allowed to suppress matched findings."""
        return self in (ExceptionStatus.ACTIVE, ExceptionStatus.EXPIRING_SOON)


class ExceptionEvaluation(_FrozenModel):
    """Audit result of evaluating one ExceptionEntry against findings and policy."""

    exception_id: NonEmptyStr
    status: ExceptionStatus
    matched_finding_ids: tuple[NonEmptyStr, ...] = ()
    reasons: tuple[str, ...] = ()
    days_remaining: int | None = None
    sod_verified: bool = False
    signature_verified: bool = False

    @property
    def match_count(self) -> int:
        """Number of findings matched by this exception."""
        return len(self.matched_finding_ids)


class GateReport(_FrozenModel):
    """Deterministic top-level result emitted by the waiverctl policy gate."""

    evaluated_at: UtcDatetime
    passed: bool
    total_findings: int = Field(ge=0)
    suppressed_findings: int = Field(ge=0)
    unwaived_findings: tuple[FindingIR, ...] = ()
    evaluations: tuple[ExceptionEvaluation, ...] = ()
    mutations: tuple[DiffMutation, ...] = ()
    policy_violations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _validate_counts(self) -> GateReport:
        if self.suppressed_findings > self.total_findings:
            raise ValueError("suppressed_findings cannot exceed total_findings")
        if len(self.unwaived_findings) > self.total_findings:
            raise ValueError("len(unwaived_findings) cannot exceed total_findings")
        if self.suppressed_findings + len(self.unwaived_findings) > self.total_findings:
            raise ValueError(
                "suppressed_findings + len(unwaived_findings) cannot exceed total_findings"
            )
        return self
