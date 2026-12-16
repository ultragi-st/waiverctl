"""Deterministic NIST OSCAL 1.1.2 Assessment Results and POA&M exporter."""

from __future__ import annotations

import copy
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any
from urllib.parse import quote

from jsonschema import Draft202012Validator, ValidationError  # type: ignore[import-untyped]

from waiverctl.models import (
    ExceptionEntry,
    ExceptionEvaluation,
    FindingIR,
    GateReport,
)

OSCAL_VERSION = "1.1.2"
_WAIVERCTL_UUID_NAMESPACE = uuid.UUID("7f3b5c4e-9d1a-4f2b-8a6c-1e4d7b9c2f0a")
_UUID_PATTERN = (
    r"\A[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[45][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}\Z"
)
_RFC3339_PATTERN = (
    r"\A\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"[Tt](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?"
    r"(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
_RFC3339_RE = re.compile(_RFC3339_PATTERN)


def _det_uuid(*parts: str) -> str:
    """Generate a deterministic RFC 4122 UUIDv5 compliant with OSCAL 1.1.2.

    Length-prefixes each component so delimiter characters inside parts cannot
    produce cross-boundary collisions (e.g. ``('f1|a', 'b')`` vs ``('f1', 'a|b')``).
    """
    encoded = "|".join(f"{len(part)}:{part}" for part in parts)
    return str(uuid.uuid5(_WAIVERCTL_UUID_NAMESPACE, encoded))


def _tool_namespace_uri(tool: str) -> str:
    """Build a valid RFC 3986 HTTPS URI for a scanner tool facet system."""
    encoded_tool = quote(tool.strip().lower(), safe="-._~")
    return f"https://waiverctl.dev/ns/tool/{encoded_tool}"


def _build_metadata(title: str, evaluated_at_iso: str, system_name: str) -> dict[str, Any]:
    """Build a valid OSCAL 1.1.2 metadata block."""
    return {
        "title": title,
        "last-modified": evaluated_at_iso,
        "version": "0.1.0",
        "oscal-version": OSCAL_VERSION,
        "roles": [
            {
                "id": "assessor",
                "title": "Automated Governance Gate (waiverctl)",
            },
            {
                "id": "system-owner",
                "title": f"{system_name} System Owner",
            },
        ],
        "parties": [
            {
                "uuid": _det_uuid("party", system_name),
                "type": "organization",
                "name": system_name,
            }
        ],
    }


def _finding_props(finding: FindingIR) -> list[dict[str, str]]:
    """Build deterministic OSCAL property entries for a FindingIR."""
    props: list[dict[str, str]] = [
        {"name": "finding-id", "value": finding.finding_id},
        {"name": "tool", "value": finding.tool},
        {"name": "rule-id", "value": finding.rule_id},
        {"name": "severity", "value": finding.severity.value},
        {"name": "fingerprint", "value": finding.fingerprint},
    ]
    if finding.file_path is not None:
        props.append({"name": "file-path", "value": finding.file_path})
    if finding.start_line is not None:
        props.append({"name": "start-line", "value": str(finding.start_line)})
    if finding.resource_id is not None:
        props.append({"name": "resource-id", "value": finding.resource_id})
    for ctrl in sorted(set(finding.controls)):
        props.append({"name": "control-id", "value": ctrl})
    return props


def _build_observation(finding: FindingIR, evaluated_at_iso: str) -> dict[str, Any]:
    """Convert a FindingIR into an OSCAL 1.1.2 observation object."""
    location = finding.file_path or finding.resource_id or "unspecified-target"
    return {
        "uuid": _det_uuid("observation", finding.finding_id),
        "title": f"{finding.tool}:{finding.rule_id} on {location}",
        "description": finding.message,
        "methods": ["TEST"],
        "collected": evaluated_at_iso,
        "props": _finding_props(finding),
    }


def _build_risk_for_waiver(
    finding: FindingIR,
    exc: ExceptionEntry,
    evaluation: ExceptionEvaluation,
    evaluated_at_iso: str,
) -> dict[str, Any]:
    """Build an OSCAL 1.1.2 deviation-approved risk object for an active waiver."""
    expires_iso = exc.effective_expires_at.isoformat()
    risk_uuid = _det_uuid("risk", finding.finding_id, exc.id)
    props: list[dict[str, str]] = [
        {"name": "exception-id", "value": exc.id},
        {"name": "exception-status", "value": evaluation.status.value},
        {"name": "requester", "value": exc.requester},
        {"name": "approver", "value": exc.approver or "unassigned"},
        {"name": "expires-at", "value": expires_iso},
        {"name": "sod-verified", "value": str(evaluation.sod_verified).lower()},
        {"name": "signature-verified", "value": str(evaluation.signature_verified).lower()},
        {"name": "severity", "value": finding.severity.value},
    ]
    if exc.ticket:
        props.append({"name": "ticket", "value": exc.ticket})

    mitigating_factors: list[dict[str, Any]] = []
    if exc.compensating_control.strip():
        mitigating_factors.append(
            {
                "uuid": _det_uuid("mitigating-factor", exc.id, finding.finding_id),
                "description": exc.compensating_control,
            }
        )

    remediation_tasks: list[dict[str, Any]] = [
        {
            "uuid": _det_uuid("milestone", exc.id, finding.finding_id, "remediate"),
            "type": "milestone",
            "title": f"Remediate {finding.rule_id} before waiver {exc.id} expiry",
            "description": (
                f"Complete remediation or formal renewal for {finding.finding_id} "
                f"(ticket: {exc.ticket or 'unassigned'})."
            ),
            "timing": {
                "within-date-range": {
                    "start": exc.created_at.isoformat(),
                    "end": expires_iso,
                }
            },
        }
    ]

    log_entries: list[dict[str, Any]] = [
        {
            "uuid": _det_uuid("risk-log", exc.id, "created"),
            "title": f"Waiver {exc.id} created",
            "description": exc.justification,
            "start": exc.created_at.isoformat(),
            "status-change": "deviation-approved",
        }
    ]
    for idx, renewal in enumerate(exc.renewals):
        log_entries.append(
            {
                "uuid": _det_uuid("risk-log", exc.id, f"renewal-{idx}"),
                "title": f"Waiver {exc.id} renewed (#{idx + 1})",
                "description": (
                    f"{renewal.reason} (approver={renewal.approver}, "
                    f"new_expires_at={renewal.new_expires_at.isoformat()})"
                ),
                "start": renewal.renewed_at.isoformat(),
                "status-change": "deviation-approved",
            }
        )

    risk: dict[str, Any] = {
        "uuid": risk_uuid,
        "title": f"Risk Deviation {exc.id}: {finding.rule_id}",
        "description": finding.message,
        "statement": (
            f"Approved temporary risk deviation ({exc.id}) for {finding.tool}:{finding.rule_id}: "
            f"{exc.justification}"
        ),
        "status": "deviation-approved",
        "props": props,
        "characterizations": [
            {
                "origin": {
                    "actors": [
                        {
                            "type": "tool",
                            "actor-uuid": _det_uuid("tool", finding.tool),
                        }
                    ]
                },
                "facets": [
                    {
                        "name": "severity",
                        "system": "https://waiverctl.dev/ns/severity",
                        "value": finding.severity.value,
                    },
                    {
                        "name": "rule-id",
                        "system": _tool_namespace_uri(finding.tool),
                        "value": finding.rule_id,
                    },
                ],
            }
        ],
        "deadline": expires_iso,
        "remediations": [
            {
                "uuid": _det_uuid("remediation", exc.id, finding.finding_id),
                "lifecycle": "planned",
                "title": f"Planned remediation for {exc.id}",
                "description": (
                    f"Track remediation via {exc.ticket or 'unassigned'} prior to {expires_iso}."
                ),
                "tasks": remediation_tasks,
            }
        ],
        "risk-log": {"entries": log_entries},
    }
    if mitigating_factors:
        risk["mitigating-factors"] = mitigating_factors
    return risk


def _build_open_risk(
    finding: FindingIR,
    invalid_evals: Sequence[tuple[ExceptionEntry | None, ExceptionEvaluation]],
) -> dict[str, Any]:
    """Build an OSCAL 1.1.2 open risk object for an unwaived or expired-waiver finding."""
    risk_uuid = _det_uuid("risk", finding.finding_id, "open")
    props: list[dict[str, str]] = [
        {"name": "finding-id", "value": finding.finding_id},
        {"name": "severity", "value": finding.severity.value},
        {"name": "waiver-state", "value": "expired-or-invalid" if invalid_evals else "unwaived"},
    ]
    reason_notes: list[str] = []
    for _exc, ev in invalid_evals:
        props.append({"name": "invalid-exception-id", "value": ev.exception_id})
        props.append({"name": "invalid-exception-status", "value": ev.status.value})
        detail = "; ".join(ev.reasons) if ev.reasons else ev.status.value
        reason_notes.append(f"{ev.exception_id} ({ev.status.value}: {detail})")

    if reason_notes:
        statement = (
            f"Open risk for {finding.tool}:{finding.rule_id}. "
            f"Associated waiver(s) not valid for suppression: {', '.join(reason_notes)}."
        )
    else:
        statement = (
            f"Open unwaived risk for {finding.tool}:{finding.rule_id}: {finding.message}"
        )

    return {
        "uuid": risk_uuid,
        "title": f"Open Risk: {finding.rule_id} ({finding.finding_id})",
        "description": finding.message,
        "statement": statement,
        "status": "open",
        "props": props,
        "characterizations": [
            {
                "origin": {
                    "actors": [
                        {
                            "type": "tool",
                            "actor-uuid": _det_uuid("tool", finding.tool),
                        }
                    ]
                },
                "facets": [
                    {
                        "name": "severity",
                        "system": "https://waiverctl.dev/ns/severity",
                        "value": finding.severity.value,
                    },
                    {
                        "name": "rule-id",
                        "system": _tool_namespace_uri(finding.tool),
                        "value": finding.rule_id,
                    },
                ],
            }
        ],
    }


def build_oscal_bundle(
    report: GateReport,
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    *,
    system_name: str = "waiverctl-target",
) -> dict[str, Any]:
    """Build deterministic NIST OSCAL 1.1.2 ``assessment-results`` and ``poam`` documents.

    Active valid waivers produce ``deviation-approved`` risks and POA&M items with planned
    remediation milestones. Unwaived findings and findings whose waivers expired or failed
    policy checks produce ``open`` risks and open POA&M items.
    """
    evaluated_at_iso = report.evaluated_at.isoformat()
    exceptions_by_id = {exc.id: exc for exc in exceptions}
    sorted_findings = sorted(findings, key=lambda f: f.finding_id)

    valid_by_finding: dict[str, list[tuple[ExceptionEntry, ExceptionEvaluation]]] = {}
    invalid_by_finding: dict[str, list[tuple[ExceptionEntry | None, ExceptionEvaluation]]] = {}

    for evaluation in sorted(report.evaluations, key=lambda e: e.exception_id):
        exc = exceptions_by_id.get(evaluation.exception_id)
        is_effectively_valid = (
            evaluation.status.is_valid_for_suppression
            and exc is not None
            and exc.effective_expires_at > report.evaluated_at
        )
        for fid in evaluation.matched_finding_ids:
            if is_effectively_valid and exc is not None:
                valid_by_finding.setdefault(fid, []).append((exc, evaluation))
            else:
                invalid_by_finding.setdefault(fid, []).append((exc, evaluation))

    observations: list[dict[str, Any]] = []
    oscal_findings: list[dict[str, Any]] = []
    risks: list[dict[str, Any]] = []
    poam_items: list[dict[str, Any]] = []
    all_controls: set[str] = set()

    for finding in sorted_findings:
        obs = _build_observation(finding, evaluated_at_iso)
        observations.append(obs)
        obs_uuid = obs["uuid"]

        valid_matches = valid_by_finding.get(finding.finding_id, [])
        invalid_matches = invalid_by_finding.get(finding.finding_id, [])

        controls_for_finding = set(finding.controls)
        for exc, _ev in valid_matches:
            controls_for_finding.update(exc.controls)
        all_controls.update(controls_for_finding)

        related_risk_uuids: list[str] = []

        if valid_matches:
            for exc, evaluation in valid_matches:
                risk = _build_risk_for_waiver(finding, exc, evaluation, evaluated_at_iso)
                risks.append(risk)
                related_risk_uuids.append(risk["uuid"])

                expires_iso = exc.effective_expires_at.isoformat()
                poam_props: list[dict[str, str]] = [
                    {"name": "status", "value": "deviation-approved"},
                    {"name": "exception-id", "value": exc.id},
                    {"name": "exception-status", "value": evaluation.status.value},
                    {"name": "severity", "value": finding.severity.value},
                    {"name": "milestone-due-date", "value": expires_iso},
                ]
                if exc.ticket:
                    poam_props.append({"name": "ticket", "value": exc.ticket})

                poam_items.append(
                    {
                        "uuid": _det_uuid("poam-item", finding.finding_id, exc.id),
                        "title": f"[WAIVED] {finding.rule_id} ({exc.id})",
                        "description": (
                            f"{exc.justification} | Compensating control: "
                            f"{exc.compensating_control or 'none'} | Due: {expires_iso}"
                        ),
                        "props": poam_props,
                        "related-observations": [{"observation-uuid": obs_uuid}],
                        "related-risks": [{"risk-uuid": risk["uuid"]}],
                    }
                )
        else:
            risk = _build_open_risk(finding, invalid_matches)
            risks.append(risk)
            related_risk_uuids.append(risk["uuid"])

            poam_props = [
                {"name": "status", "value": "open"},
                {"name": "severity", "value": finding.severity.value},
                {"name": "tool", "value": finding.tool},
                {"name": "rule-id", "value": finding.rule_id},
            ]
            for _exc, ev in invalid_matches:
                poam_props.append({"name": "invalid-exception-id", "value": ev.exception_id})
                poam_props.append({"name": "invalid-exception-status", "value": ev.status.value})

            poam_items.append(
                {
                    "uuid": _det_uuid("poam-item", finding.finding_id, "open"),
                    "title": f"[OPEN] {finding.rule_id} ({finding.finding_id})",
                    "description": risk["statement"],
                    "props": poam_props,
                    "related-observations": [{"observation-uuid": obs_uuid}],
                    "related-risks": [{"risk-uuid": risk["uuid"]}],
                }
            )

        target_control = (
            sorted(controls_for_finding)[0] if controls_for_finding else finding.rule_id
        )
        oscal_findings.append(
            {
                "uuid": _det_uuid("finding", finding.finding_id),
                "title": f"{finding.tool}:{finding.rule_id}",
                "description": finding.message,
                "target": {
                    "type": "objective-id",
                    "target-id": target_control,
                    "status": {
                        "state": "satisfied" if valid_matches else "not-satisfied",
                    },
                },
                "related-observations": [{"observation-uuid": obs_uuid}],
                "related-risks": [{"risk-uuid": ruuid} for ruuid in related_risk_uuids],
            }
        )

    control_selection: dict[str, Any]
    if all_controls:
        control_selection = {
            "include-controls": [{"control-id": c} for c in sorted(all_controls)]
        }
    else:
        control_selection = {"include-all": {}}

    result_entry: dict[str, Any] = {
        "uuid": _det_uuid("result", system_name, evaluated_at_iso),
        "title": f"{system_name} Waiver Gate Evaluation",
        "description": (
            f"Gate passed={report.passed}; total_findings={report.total_findings}; "
            f"suppressed={report.suppressed_findings}; "
            f"unwaived={len(report.unwaived_findings)}."
        ),
        "start": evaluated_at_iso,
        "end": evaluated_at_iso,
        "reviewed-controls": {
            "control-selections": [control_selection],
        },
    }
    if observations:
        result_entry["observations"] = observations
    if oscal_findings:
        result_entry["findings"] = oscal_findings
    if risks:
        result_entry["risks"] = risks

    assessment_results_doc: dict[str, Any] = {
        "assessment-results": {
            "uuid": _det_uuid("assessment-results", system_name, evaluated_at_iso),
            "metadata": _build_metadata(
                f"{system_name} Security Assessment Results",
                evaluated_at_iso,
                system_name,
            ),
            "import-ap": {"href": "#waiverctl-assessment-plan"},
            "results": [result_entry],
        }
    }

    poam_body: dict[str, Any] = {
        "uuid": _det_uuid("poam", system_name, evaluated_at_iso),
        "metadata": _build_metadata(
            f"{system_name} Plan of Action and Milestones (POA&M)",
            evaluated_at_iso,
            system_name,
        ),
        "system-id": {
            "identifier-type": "https://ietf.org/rfc/rfc4122",
            "id": _det_uuid("system", system_name),
        },
    }
    if observations:
        poam_body["observations"] = copy.deepcopy(observations)
    if risks:
        poam_body["risks"] = copy.deepcopy(risks)
    if poam_items:
        poam_body["poam-items"] = poam_items

    poam_doc: dict[str, Any] = {
        "plan-of-action-and-milestones": poam_body,
    }

    return {
        "assessment-results": assessment_results_doc,
        "poam": poam_doc,
    }


_UUID_SCHEMA: dict[str, Any] = {"type": "string", "pattern": _UUID_PATTERN}
_TIMESTAMP_SCHEMA: dict[str, Any] = {"type": "string", "pattern": _RFC3339_PATTERN}

_PROP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["name", "value"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "value": {"type": "string"},
        "ns": {"type": "string"},
        "class": {"type": "string"},
    },
}

_ROLE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["id", "title"],
    "additionalProperties": False,
    "properties": {
        "id": {"type": "string", "minLength": 1},
        "title": {"type": "string", "minLength": 1},
    },
}

_PARTY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "type"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "type": {"type": "string", "enum": ["person", "organization"]},
        "name": {"type": "string", "minLength": 1},
    },
}

_METADATA_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["title", "last-modified", "version", "oscal-version"],
    "additionalProperties": False,
    "properties": {
        "title": {"type": "string", "minLength": 1},
        "last-modified": _TIMESTAMP_SCHEMA,
        "version": {"type": "string", "minLength": 1},
        "oscal-version": {"const": OSCAL_VERSION},
        "roles": {"type": "array", "minItems": 1, "items": _ROLE_SCHEMA},
        "parties": {"type": "array", "minItems": 1, "items": _PARTY_SCHEMA},
    },
}

_RELATED_OBSERVATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["observation-uuid"],
    "additionalProperties": False,
    "properties": {
        "observation-uuid": _UUID_SCHEMA,
    },
}

_RELATED_RISK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["risk-uuid"],
    "additionalProperties": False,
    "properties": {
        "risk-uuid": _UUID_SCHEMA,
    },
}

_OBSERVATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "description", "methods", "collected"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "title": {"type": "string"},
        "description": {"type": "string", "minLength": 1},
        "methods": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "enum": ["EXAMINE", "INTERVIEW", "TEST", "UNKNOWN"]},
        },
        "collected": _TIMESTAMP_SCHEMA,
        "props": {"type": "array", "minItems": 1, "items": _PROP_SCHEMA},
    },
}

_TASK_TIMING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["within-date-range"],
    "additionalProperties": False,
    "properties": {
        "within-date-range": {
            "type": "object",
            "required": ["start", "end"],
            "additionalProperties": False,
            "properties": {
                "start": _TIMESTAMP_SCHEMA,
                "end": _TIMESTAMP_SCHEMA,
            },
        }
    },
}

_REMEDIATION_TASK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "type", "title"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "type": {"type": "string", "minLength": 1},
        "title": {"type": "string", "minLength": 1},
        "description": {"type": "string"},
        "timing": _TASK_TIMING_SCHEMA,
    },
    "if": {"properties": {"type": {"const": "milestone"}}, "required": ["type"]},
    "then": {"required": ["timing"]},
}

_CHARACTERIZATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["origin", "facets"],
    "additionalProperties": False,
    "properties": {
        "origin": {
            "type": "object",
            "required": ["actors"],
            "additionalProperties": False,
            "properties": {
                "actors": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "required": ["type", "actor-uuid"],
                        "additionalProperties": False,
                        "properties": {
                            "type": {"type": "string", "minLength": 1},
                            "actor-uuid": _UUID_SCHEMA,
                        },
                    },
                }
            },
        },
        "facets": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["name", "system", "value"],
                "additionalProperties": False,
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "system": {"type": "string", "pattern": r"\Ahttps?://\S+\Z"},
                    "value": {"type": "string", "minLength": 1},
                },
            },
        },
    },
}

_MITIGATING_FACTOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "description"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "description": {"type": "string", "minLength": 1},
    },
}

_RISK_LOG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["entries"],
    "additionalProperties": False,
    "properties": {
        "entries": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["uuid", "title", "start"],
                "additionalProperties": False,
                "properties": {
                    "uuid": _UUID_SCHEMA,
                    "title": {"type": "string", "minLength": 1},
                    "description": {"type": "string"},
                    "start": _TIMESTAMP_SCHEMA,
                    "status-change": {"type": "string", "minLength": 1},
                },
            },
        }
    },
}

_RISK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "title", "description", "statement", "status"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "title": {"type": "string", "minLength": 1},
        "description": {"type": "string", "minLength": 1},
        "statement": {"type": "string", "minLength": 1},
        "status": {
            "type": "string",
            "enum": [
                "open",
                "investigating",
                "remediating",
                "deviation-requested",
                "deviation-approved",
                "closed",
            ],
        },
        "props": {"type": "array", "minItems": 1, "items": _PROP_SCHEMA},
        "characterizations": {
            "type": "array",
            "minItems": 1,
            "items": _CHARACTERIZATION_SCHEMA,
        },
        "mitigating-factors": {
            "type": "array",
            "minItems": 1,
            "items": _MITIGATING_FACTOR_SCHEMA,
        },
        "deadline": _TIMESTAMP_SCHEMA,
        "remediations": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["uuid", "lifecycle", "title", "description"],
                "additionalProperties": False,
                "properties": {
                    "uuid": _UUID_SCHEMA,
                    "lifecycle": {"type": "string", "minLength": 1},
                    "title": {"type": "string", "minLength": 1},
                    "description": {"type": "string", "minLength": 1},
                    "tasks": {
                        "type": "array",
                        "minItems": 1,
                        "items": _REMEDIATION_TASK_SCHEMA,
                    },
                },
            },
        },
        "risk-log": _RISK_LOG_SCHEMA,
    },
    "if": {"properties": {"status": {"const": "deviation-approved"}}, "required": ["status"]},
    "then": {
        "required": ["deadline", "remediations"],
        "properties": {
            "remediations": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": ["tasks"],
                    "properties": {
                        "tasks": {
                            "type": "array",
                            "minItems": 1,
                        }
                    },
                },
            }
        },
    },
}

_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "title", "description", "target"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "title": {"type": "string", "minLength": 1},
        "description": {"type": "string", "minLength": 1},
        "target": {
            "type": "object",
            "required": ["type", "target-id", "status"],
            "additionalProperties": False,
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["statement-id", "objective-id"],
                },
                "target-id": {"type": "string", "minLength": 1},
                "status": {
                    "type": "object",
                    "required": ["state"],
                    "additionalProperties": False,
                    "properties": {
                        "state": {
                            "type": "string",
                            "enum": ["satisfied", "not-satisfied"],
                        }
                    },
                },
            },
        },
        "related-observations": {
            "type": "array",
            "minItems": 1,
            "items": _RELATED_OBSERVATION_SCHEMA,
        },
        "related-risks": {
            "type": "array",
            "minItems": 1,
            "items": _RELATED_RISK_SCHEMA,
        },
    },
}

_POAM_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["uuid", "title", "description"],
    "additionalProperties": False,
    "properties": {
        "uuid": _UUID_SCHEMA,
        "title": {"type": "string", "minLength": 1},
        "description": {"type": "string", "minLength": 1},
        "props": {"type": "array", "minItems": 1, "items": _PROP_SCHEMA},
        "related-observations": {
            "type": "array",
            "minItems": 1,
            "items": _RELATED_OBSERVATION_SCHEMA,
        },
        "related-risks": {
            "type": "array",
            "minItems": 1,
            "items": _RELATED_RISK_SCHEMA,
        },
    },
}

_CONTROL_SELECTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "include-all": {"type": "object", "additionalProperties": False},
        "include-controls": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["control-id"],
                "additionalProperties": False,
                "properties": {"control-id": {"type": "string", "minLength": 1}},
            },
        },
    },
}

OSCAL_BUNDLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["assessment-results", "poam"],
    "additionalProperties": False,
    "properties": {
        "assessment-results": {
            "type": "object",
            "required": ["assessment-results"],
            "additionalProperties": False,
            "properties": {
                "assessment-results": {
                    "type": "object",
                    "required": ["uuid", "metadata", "import-ap", "results"],
                    "additionalProperties": False,
                    "properties": {
                        "uuid": _UUID_SCHEMA,
                        "metadata": _METADATA_SCHEMA,
                        "import-ap": {
                            "type": "object",
                            "required": ["href"],
                            "additionalProperties": False,
                            "properties": {"href": {"type": "string", "minLength": 1}},
                        },
                        "results": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": [
                                    "uuid",
                                    "title",
                                    "description",
                                    "start",
                                    "reviewed-controls",
                                ],
                                "additionalProperties": False,
                                "properties": {
                                    "uuid": _UUID_SCHEMA,
                                    "title": {"type": "string", "minLength": 1},
                                    "description": {"type": "string", "minLength": 1},
                                    "start": _TIMESTAMP_SCHEMA,
                                    "end": _TIMESTAMP_SCHEMA,
                                    "reviewed-controls": {
                                        "type": "object",
                                        "required": ["control-selections"],
                                        "additionalProperties": False,
                                        "properties": {
                                            "control-selections": {
                                                "type": "array",
                                                "minItems": 1,
                                                "items": _CONTROL_SELECTION_SCHEMA,
                                            }
                                        },
                                    },
                                    "observations": {
                                        "type": "array",
                                        "minItems": 1,
                                        "items": _OBSERVATION_SCHEMA,
                                    },
                                    "findings": {
                                        "type": "array",
                                        "minItems": 1,
                                        "items": _FINDING_SCHEMA,
                                    },
                                    "risks": {
                                        "type": "array",
                                        "minItems": 1,
                                        "items": _RISK_SCHEMA,
                                    },
                                },
                            },
                        },
                    },
                }
            },
        },
        "poam": {
            "type": "object",
            "required": ["plan-of-action-and-milestones"],
            "additionalProperties": False,
            "properties": {
                "plan-of-action-and-milestones": {
                    "type": "object",
                    "required": ["uuid", "metadata"],
                    "additionalProperties": False,
                    "properties": {
                        "uuid": _UUID_SCHEMA,
                        "metadata": _METADATA_SCHEMA,
                        "system-id": {
                            "type": "object",
                            "required": ["id"],
                            "additionalProperties": False,
                            "properties": {
                                "identifier-type": {"type": "string", "minLength": 1},
                                "id": {"type": "string", "minLength": 1},
                            },
                            "if": {
                                "properties": {
                                    "identifier-type": {
                                        "const": "https://ietf.org/rfc/rfc4122"
                                    }
                                },
                                "required": ["identifier-type"],
                            },
                            "then": {"properties": {"id": _UUID_SCHEMA}},
                        },
                        "observations": {
                            "type": "array",
                            "minItems": 1,
                            "items": _OBSERVATION_SCHEMA,
                        },
                        "risks": {
                            "type": "array",
                            "minItems": 1,
                            "items": _RISK_SCHEMA,
                        },
                        "poam-items": {
                            "type": "array",
                            "minItems": 1,
                            "items": _POAM_ITEM_SCHEMA,
                        },
                    },
                }
            },
        },
    },
}

_BUNDLE_VALIDATOR = Draft202012Validator(OSCAL_BUNDLE_SCHEMA)


def _assert_rfc3339(value: str, field_path: str) -> None:
    """Verify that a timestamp string is both RFC 3339 formatted and a valid calendar date."""
    if not _RFC3339_RE.match(value):
        raise ValidationError(f"Invalid RFC 3339 timestamp at {field_path}: {value!r}")
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(f"Invalid calendar timestamp at {field_path}: {value!r}") from exc


def _validate_risk_timestamps_and_milestones(
    risks: Sequence[Mapping[str, Any]],
    prefix: str,
) -> None:
    """Validate calendar timestamps and milestone requirements on risk objects."""
    for idx, risk in enumerate(risks):
        risk_path = f"{prefix}[{idx}]"
        if "deadline" in risk:
            _assert_rfc3339(risk["deadline"], f"{risk_path}.deadline")

        has_milestone_with_timing = False
        for r_idx, rem in enumerate(risk.get("remediations", ())):
            for t_idx, task in enumerate(rem.get("tasks", ())):
                timing = task.get("timing")
                if isinstance(timing, Mapping):
                    date_range = timing.get("within-date-range")
                    if isinstance(date_range, Mapping):
                        _assert_rfc3339(
                            date_range["start"],
                            f"{risk_path}.remediations[{r_idx}].tasks[{t_idx}].timing.start",
                        )
                        _assert_rfc3339(
                            date_range["end"],
                            f"{risk_path}.remediations[{r_idx}].tasks[{t_idx}].timing.end",
                        )
                        if task.get("type") == "milestone":
                            has_milestone_with_timing = True

        risk_log = risk.get("risk-log")
        if isinstance(risk_log, Mapping):
            for e_idx, entry in enumerate(risk_log.get("entries", ())):
                _assert_rfc3339(entry["start"], f"{risk_path}.risk-log.entries[{e_idx}].start")

        if risk.get("status") == "deviation-approved" and not has_milestone_with_timing:
            raise ValidationError(
                f"{risk_path} has status 'deviation-approved' without a timed milestone task"
            )


def validate_oscal_bundle(bundle: Mapping[str, Any]) -> None:
    """Validate an OSCAL 1.1.2 bundle using jsonschema and semantic consistency rules.

    Raises ``jsonschema.ValidationError`` on schema, timestamp, milestone, or
    POA&M-to-risk status contradiction failures.
    """
    payload = dict(bundle)
    _BUNDLE_VALIDATOR.validate(payload)

    ar = payload["assessment-results"]["assessment-results"]
    _assert_rfc3339(ar["metadata"]["last-modified"], "assessment-results.metadata.last-modified")
    for r_idx, res in enumerate(ar["results"]):
        _assert_rfc3339(res["start"], f"assessment-results.results[{r_idx}].start")
        if "end" in res:
            _assert_rfc3339(res["end"], f"assessment-results.results[{r_idx}].end")
        for o_idx, obs in enumerate(res.get("observations", ())):
            _assert_rfc3339(
                obs["collected"],
                f"assessment-results.results[{r_idx}].observations[{o_idx}].collected",
            )
        _validate_risk_timestamps_and_milestones(
            res.get("risks", ()),
            f"assessment-results.results[{r_idx}].risks",
        )

    poam = payload["poam"]["plan-of-action-and-milestones"]
    _assert_rfc3339(poam["metadata"]["last-modified"], "poam.metadata.last-modified")
    for o_idx, obs in enumerate(poam.get("observations", ())):
        _assert_rfc3339(obs["collected"], f"poam.observations[{o_idx}].collected")
    poam_risks = poam.get("risks", ())
    _validate_risk_timestamps_and_milestones(poam_risks, "poam.risks")

    risks_by_uuid = {r["uuid"]: r for r in poam_risks}
    for p_idx, item in enumerate(poam.get("poam-items", ())):
        props_by_name = {p["name"]: p["value"] for p in item.get("props", ())}
        item_status = props_by_name.get("status")
        related_risks = item.get("related-risks")

        if item_status == "deviation-approved":
            due_date = props_by_name.get("milestone-due-date")
            if not due_date:
                raise ValidationError(
                    f"poam.poam-items[{p_idx}] with status 'deviation-approved' "
                    "is missing required 'milestone-due-date' property"
                )
            _assert_rfc3339(due_date, f"poam.poam-items[{p_idx}].props[milestone-due-date]")
            if not related_risks:
                raise ValidationError(
                    f"poam.poam-items[{p_idx}] with status 'deviation-approved' "
                    "is missing required 'related-risks'"
                )
            for rel in related_risks:
                ref_risk = risks_by_uuid.get(rel["risk-uuid"])
                if ref_risk is None or ref_risk.get("status") != "deviation-approved":
                    raise ValidationError(
                        f"poam.poam-items[{p_idx}] claims 'deviation-approved' but referenced "
                        f"risk {rel['risk-uuid']!r} is "
                        f"{ref_risk.get('status') if ref_risk is not None else 'missing'!r}"
                    )
        elif item_status == "open" and related_risks:
            for rel in related_risks:
                ref_risk = risks_by_uuid.get(rel["risk-uuid"])
                if ref_risk is not None and ref_risk.get("status") == "deviation-approved":
                    raise ValidationError(
                        f"poam.poam-items[{p_idx}] claims 'open' but referenced "
                        f"risk {rel['risk-uuid']!r} is 'deviation-approved'"
                    )
