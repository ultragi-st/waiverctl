"""Multi-scanner finding ingestion and canonical FindingIR normalization.

Supports automatic format detection and deterministic normalization for:
- OASIS SARIF 2.1.0 (Checkov, Trivy, Semgrep, cfn-lint, etc.)
- Prowler OCSF JSON (Compliance / Security Findings)
- Cloud Custodian JSON (bare ``resources.json`` or wrapped policy exports)
"""

from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from waiverctl.crosswalk import map_controls, normalize_tool_name
from waiverctl.models import FindingIR, Severity

_WINDOWS_DRIVE_PREFIX_RE = re.compile(r"^([A-Za-z]):(?:/(.*))?$")
_INT_STR_RE = re.compile(r"^[+-]?\d+$", re.ASCII)

_PREFERRED_PARTIAL_FP_KEYS: tuple[str, ...] = (
    "primaryLocationLineHash",
    "findingId",
    "resourceId",
    "commitSha",
)

_CUSTODIAN_RESOURCE_ID_KEYS: tuple[str, ...] = (
    "Arn",
    "arn",
    "ResourceArn",
    "resource_arn",
    "ResourceId",
    "resource_id",
    "selfLink",
    "BucketName",
    "InstanceId",
    "GroupId",
    "DBInstanceIdentifier",
    "UserName",
    "RoleName",
    "id",
    "Id",
    "Name",
    "name",
)

_CUSTODIAN_HINT_KEYS: frozenset[str] = frozenset(
    {
        "c7n:MatchedFilters",
        "c7n:policy",
        "c7n:MarkedForOp",
        *_CUSTODIAN_RESOURCE_ID_KEYS,
    }
)

_OCSF_SEVERITY_ID_MAP: dict[int, Severity] = {
    0: Severity.INFO,
    1: Severity.INFO,
    2: Severity.LOW,
    3: Severity.MEDIUM,
    4: Severity.HIGH,
    5: Severity.CRITICAL,
    6: Severity.CRITICAL,
}


class IngestError(ValueError):
    """Raised when a scanner report cannot be read or detected."""


class IngestFormat(StrEnum):
    """Supported scanner input formats."""

    SARIF = "sarif"
    PROWLER_OCSF = "prowler_ocsf"
    CLOUD_CUSTODIAN = "cloud_custodian"


def normalize_posix_path(raw_path: str | None) -> str | None:
    """Normalize a file path or ``file://`` URI to a clean POSIX path.

    - Unquotes percent-encoded URIs everywhere (not only under ``file://``).
    - Normalizes Windows backslashes and drive-letter casing (``C:/...``).
    - Strips leading ``/`` and ``//`` prefixes for repository-relative parity.
    - Rejects repository-escaping ``..`` path traversal by returning ``None``.
    """
    if raw_path is None:
        return None
    cleaned = raw_path.strip()
    if not cleaned:
        return None

    if cleaned.lower().startswith("file://"):
        cleaned = cleaned[7:]

    cleaned = unquote(cleaned)
    cleaned = cleaned.replace("\\", "/")
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return None

    drive_match = _WINDOWS_DRIVE_PREFIX_RE.match(cleaned)
    if drive_match is not None:
        drive = drive_match.group(1).upper()
        rest = (drive_match.group(2) or "").lstrip("/")
        if not rest:
            return None
        norm_rest = posixpath.normpath(rest)
        while norm_rest.startswith("./"):
            norm_rest = norm_rest[2:]
        if not norm_rest or norm_rest == ".":
            return None
        if ".." in norm_rest.split("/"):
            return None
        return f"{drive}:/{norm_rest}"

    normalized = posixpath.normpath(cleaned)
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    if not normalized or normalized == ".":
        return None
    if ".." in normalized.split("/"):
        return None
    return normalized


def _length_prefix_encode(parts: Sequence[str]) -> bytes:
    """Injectively encode a sequence of strings with UTF-8 byte-length prefixes."""
    chunks: list[bytes] = []
    for part in parts:
        encoded = part.encode("utf-8")
        chunks.append(f"{len(encoded)}:".encode("ascii"))
        chunks.append(encoded)
        chunks.append(b"\x00")
    return b"".join(chunks)


def compute_fingerprint(
    tool: str,
    rule_id: str,
    *,
    resource_id: str | None = None,
    partial_fingerprint: str | None = None,
    file_path: str | None = None,
    fallback_anchor: str | None = None,
) -> str:
    """Compute a domain-separated, length-prefixed SHA-256 finding fingerprint.

    Anchor precedence: ``resource_id`` > ``partial_fingerprint`` > POSIX-normalized
    ``file_path`` > ``fallback_anchor``. Each anchor kind is explicitly domain-separated
    and every field is length-prefixed so delimiter injection cannot collide.
    """
    canonical_tool = normalize_tool_name(tool)
    canonical_rule = rule_id.strip()
    normalized_path = normalize_posix_path(file_path)

    res_val = resource_id.strip() if resource_id is not None and resource_id.strip() else None
    pfp_val = (
        partial_fingerprint.strip()
        if partial_fingerprint is not None and partial_fingerprint.strip()
        else None
    )
    fb_val = (
        fallback_anchor.strip()
        if fallback_anchor is not None and fallback_anchor.strip()
        else None
    )

    parts: list[str] = ["waiverctl-fp-v2", canonical_tool, canonical_rule]
    if res_val is not None:
        parts.extend(["resource_id", res_val])
    elif pfp_val is not None:
        parts.extend(["partial_fingerprint", pfp_val])
    elif normalized_path is not None:
        if fb_val is not None:
            parts.extend(["file_path_occurrence", normalized_path, fb_val])
        else:
            parts.extend(["file_path", normalized_path])
    elif fb_val is not None:
        parts.extend(["fallback", fb_val])
    else:
        parts.extend(["none", ""])

    return hashlib.sha256(_length_prefix_encode(parts)).hexdigest()


def _parse_severity(
    value: Any,
    *,
    default: Severity = Severity.MEDIUM,
) -> Severity:
    """Normalize string, SARIF level, CVSS score, or OCSF severity_id to Severity."""
    if isinstance(value, Severity):
        return value
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return _OCSF_SEVERITY_ID_MAP.get(value, default)
    if isinstance(value, float):
        if not math.isfinite(value):
            return default
        return _severity_from_cvss(value)
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if not cleaned:
            return default
        try:
            numeric = float(cleaned)
        except ValueError:
            pass
        else:
            if not math.isfinite(numeric):
                return default
            return _severity_from_cvss(numeric)

        if cleaned in {"critical", "fatal", "very_high", "very-high"}:
            return Severity.CRITICAL
        if cleaned in {"high", "error"}:
            return Severity.HIGH
        if cleaned in {"medium", "moderate", "warning", "warn"}:
            return Severity.MEDIUM
        if cleaned == "low":
            return Severity.LOW
        if cleaned in {"info", "informational", "note", "none", "unknown"}:
            return Severity.INFO
    return default


def _parse_ocsf_severity_id(
    value: Any,
    *,
    default: Severity = Severity.MEDIUM,
) -> Severity:
    """Parse an OCSF ``severity_id`` (int or stringified int) without CVSS misinterpretation."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return _OCSF_SEVERITY_ID_MAP.get(value, default)
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return default
        if _INT_STR_RE.match(cleaned):
            return _OCSF_SEVERITY_ID_MAP.get(int(cleaned), default)
        return _parse_severity(cleaned, default=default)
    return _parse_severity(value, default=default)


def _has_severity_value(value: Any) -> bool:
    if value is None:
        return False
    return not (isinstance(value, str) and not value.strip())


def _severity_from_cvss(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def _non_empty_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return stripped
    return None


def _is_ocsf_record(item: Any) -> bool:
    if not isinstance(item, Mapping):
        return False
    if "class_uid" in item or "finding_info" in item or "severity_id" in item:
        return True
    metadata = item.get("metadata")
    return isinstance(metadata, Mapping) and ("product" in metadata or "event_code" in metadata)


def detect_format(payload: Any) -> IngestFormat:
    """Auto-detect whether a parsed JSON payload is SARIF, Prowler OCSF, or Cloud Custodian."""
    if isinstance(payload, Mapping):
        runs = payload.get("runs")
        if isinstance(runs, list):
            version = str(payload.get("version", ""))
            schema = str(payload.get("$schema", "")).lower()
            has_sarif_runs = any(
                isinstance(run, Mapping) and ("tool" in run or "results" in run) for run in runs
            )
            if version.startswith("2.1") or "sarif" in schema or has_sarif_runs:
                return IngestFormat.SARIF

        if isinstance(payload.get("policies"), list):
            return IngestFormat.CLOUD_CUSTODIAN
        if isinstance(payload.get("resources"), list) and any(
            key in payload for key in ("policy", "policy_name", "name")
        ):
            return IngestFormat.CLOUD_CUSTODIAN

        if _is_ocsf_record(payload):
            return IngestFormat.PROWLER_OCSF

        raise IngestError("Unsupported JSON object format; expected SARIF, OCSF, or Custodian")

    if isinstance(payload, list):
        dict_items = [item for item in payload if isinstance(item, Mapping)]
        if not dict_items:
            raise IngestError("Cannot auto-detect format from empty or non-object JSON array")
        if any(_is_ocsf_record(item) for item in dict_items):
            return IngestFormat.PROWLER_OCSF
        if any(any(k in item for k in _CUSTODIAN_HINT_KEYS) for item in dict_items):
            return IngestFormat.CLOUD_CUSTODIAN
        raise IngestError("Unsupported JSON array format; expected Prowler OCSF or Cloud Custodian")

    raise IngestError(f"Unsupported JSON root type: {type(payload).__name__}")


def _extract_sarif_rules(run: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    rules_by_id: dict[str, Mapping[str, Any]] = {}
    tool_obj = run.get("tool")
    if not isinstance(tool_obj, Mapping):
        return rules_by_id

    components: list[Mapping[str, Any]] = []
    driver = tool_obj.get("driver")
    if isinstance(driver, Mapping):
        components.append(driver)
    extensions = tool_obj.get("extensions")
    if isinstance(extensions, list):
        components.extend(ext for ext in extensions if isinstance(ext, Mapping))

    for component in components:
        rules = component.get("rules")
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if isinstance(rule, Mapping):
                rule_id = _non_empty_str(rule.get("id"))
                if rule_id is not None:
                    rules_by_id[rule_id] = rule
    return rules_by_id


def _extract_sarif_partial_fp(result: Mapping[str, Any]) -> str | None:
    for field_name in ("partialFingerprints", "fingerprints"):
        fp_map = result.get(field_name)
        if not isinstance(fp_map, Mapping):
            continue
        for key in _PREFERRED_PARTIAL_FP_KEYS:
            val = _non_empty_str(fp_map.get(key))
            if val is not None:
                return val
        for key in sorted(fp_map):
            val = _non_empty_str(fp_map.get(key))
            if val is not None:
                return val
    return None


def _extract_sarif_severity(
    result: Mapping[str, Any],
    rule: Mapping[str, Any] | None,
) -> Severity:
    result_props = result.get("properties")
    if isinstance(result_props, Mapping):
        for key in ("severity", "security-severity"):
            if result_props.get(key) is not None:
                return _parse_severity(result_props.get(key))

    if rule is not None:
        rule_props = rule.get("properties")
        if isinstance(rule_props, Mapping):
            for key in ("severity", "security-severity"):
                if rule_props.get(key) is not None:
                    return _parse_severity(rule_props.get(key))

    if result.get("level") is not None:
        return _parse_severity(result.get("level"))

    if rule is not None:
        default_cfg = rule.get("defaultConfiguration")
        if isinstance(default_cfg, Mapping) and default_cfg.get("level") is not None:
            return _parse_severity(default_cfg.get("level"))

    return Severity.MEDIUM


def parse_sarif(
    payload: Mapping[str, Any],
    *,
    source_path: Path | None = None,
) -> list[FindingIR]:
    """Parse an OASIS SARIF 2.1.0 document into canonical ``FindingIR`` records."""
    runs = payload.get("runs")
    if not isinstance(runs, list):
        raise IngestError("SARIF document missing 'runs' list")

    findings: list[FindingIR] = []
    source_posix = normalize_posix_path(str(source_path)) if source_path is not None else None

    for run_index, run in enumerate(runs):
        if not isinstance(run, Mapping):
            continue
        tool_obj = run.get("tool")
        driver = tool_obj.get("driver") if isinstance(tool_obj, Mapping) else None
        raw_tool = _non_empty_str(driver.get("name")) if isinstance(driver, Mapping) else None
        tool = normalize_tool_name(raw_tool or "sarif")
        rules_by_id = _extract_sarif_rules(run)

        results = run.get("results")
        if not isinstance(results, list):
            continue

        run_findings: list[tuple[FindingIR, bool, str | None]] = []
        file_only_counts: dict[tuple[str, str, str], int] = {}

        for result_index, result in enumerate(results):
            if not isinstance(result, Mapping):
                continue

            rule_obj = result.get("rule")
            rule_id = (
                _non_empty_str(result.get("ruleId"))
                or (_non_empty_str(rule_obj.get("id")) if isinstance(rule_obj, Mapping) else None)
                or "UNKNOWN_RULE"
            )
            rule_meta = rules_by_id.get(rule_id)
            severity = _extract_sarif_severity(result, rule_meta)

            msg_obj = result.get("message")
            message = (
                (
                    _non_empty_str(msg_obj.get("text"))
                    or _non_empty_str(msg_obj.get("markdown"))
                )
                if isinstance(msg_obj, Mapping)
                else None
            )
            if message is None and rule_meta is not None:
                short_desc = rule_meta.get("shortDescription")
                if isinstance(short_desc, Mapping):
                    message = _non_empty_str(short_desc.get("text"))
            if message is None:
                message = rule_id

            file_path: str | None = None
            start_line: int | None = None
            resource_id: str | None = None

            locations = result.get("locations")
            if isinstance(locations, list) and locations:
                first_loc = locations[0]
                if isinstance(first_loc, Mapping):
                    phys = first_loc.get("physicalLocation")
                    if isinstance(phys, Mapping):
                        artifact = phys.get("artifactLocation")
                        if isinstance(artifact, Mapping):
                            file_path = normalize_posix_path(_non_empty_str(artifact.get("uri")))
                        region = phys.get("region")
                        if isinstance(region, Mapping):
                            raw_line = region.get("startLine")
                            if (
                                isinstance(raw_line, int)
                                and not isinstance(raw_line, bool)
                                and raw_line >= 1
                            ):
                                start_line = raw_line

                    logical_locs = first_loc.get("logicalLocations")
                    if isinstance(logical_locs, list) and logical_locs:
                        first_logical = logical_locs[0]
                        if isinstance(first_logical, Mapping):
                            resource_id = _non_empty_str(
                                first_logical.get("fullyQualifiedName")
                            ) or _non_empty_str(first_logical.get("name"))

            result_props = result.get("properties")
            if resource_id is None and isinstance(result_props, Mapping):
                resource_id = _non_empty_str(result_props.get("resource_id")) or _non_empty_str(
                    result_props.get("resource")
                )

            partial_fp = _extract_sarif_partial_fp(result)
            is_file_only = resource_id is None and partial_fp is None and file_path is not None
            if is_file_only and file_path is not None:
                key = (tool, rule_id, file_path)
                file_only_counts[key] = file_only_counts.get(key, 0) + 1

            unanchored_fallback: str | None = None
            if resource_id is None and partial_fp is None and file_path is None:
                line_part = str(start_line) if start_line is not None else ""
                unanchored_fallback = f"{line_part}:{message}"

            fingerprint = compute_fingerprint(
                tool,
                rule_id,
                resource_id=resource_id,
                partial_fingerprint=partial_fp,
                file_path=file_path,
                fallback_anchor=unanchored_fallback,
            )
            finding_id = f"{tool}:{rule_id}:{fingerprint[:12]}"

            metadata: dict[str, Any] = {
                "source_format": IngestFormat.SARIF.value,
                "run_index": run_index,
                "result_index": result_index,
            }
            if source_posix is not None:
                metadata["source_file"] = source_posix
            if partial_fp is not None:
                metadata["partial_fingerprint"] = partial_fp
            sarif_level = _non_empty_str(result.get("level"))
            if sarif_level is not None:
                metadata["sarif_level"] = sarif_level

            run_findings.append(
                (
                    FindingIR(
                        finding_id=finding_id,
                        tool=tool,
                        rule_id=rule_id,
                        severity=severity,
                        message=message,
                        fingerprint=fingerprint,
                        file_path=file_path,
                        start_line=start_line,
                        resource_id=resource_id,
                        controls=map_controls(tool, rule_id),
                        metadata=metadata,
                    ),
                    is_file_only,
                    partial_fp,
                )
            )

        for finding, is_file_only, partial_fp in run_findings:
            if (
                is_file_only
                and finding.file_path is not None
                and file_only_counts.get((finding.tool, finding.rule_id, finding.file_path), 0) > 1
            ):
                line_part = str(finding.start_line) if finding.start_line is not None else ""
                disambiguator = f"line={line_part}|msg={finding.message}"
                new_fp = compute_fingerprint(
                    finding.tool,
                    finding.rule_id,
                    resource_id=finding.resource_id,
                    partial_fingerprint=partial_fp,
                    file_path=finding.file_path,
                    fallback_anchor=disambiguator,
                )
                findings.append(
                    FindingIR(
                        finding_id=f"{finding.tool}:{finding.rule_id}:{new_fp[:12]}",
                        tool=finding.tool,
                        rule_id=finding.rule_id,
                        severity=finding.severity,
                        message=finding.message,
                        fingerprint=new_fp,
                        file_path=finding.file_path,
                        start_line=finding.start_line,
                        resource_id=finding.resource_id,
                        controls=finding.controls,
                        metadata=finding.metadata,
                    )
                )
            else:
                findings.append(finding)

    return findings


def parse_prowler_ocsf(
    payload: Any,
    *,
    source_path: Path | None = None,
) -> list[FindingIR]:
    """Parse Prowler OCSF JSON (array or single finding) into ``FindingIR`` records."""
    if isinstance(payload, Mapping):
        records: list[Mapping[str, Any]] = [payload]
    elif isinstance(payload, list):
        records = [item for item in payload if isinstance(item, Mapping)]
    else:
        raise IngestError("Prowler OCSF payload must be a JSON object or array")

    findings: list[FindingIR] = []
    source_posix = normalize_posix_path(str(source_path)) if source_path is not None else None

    for index, record in enumerate(records):
        status_code = _non_empty_str(record.get("status_code"))
        if status_code is not None and status_code.upper() == "PASS":
            continue

        meta_obj = record.get("metadata")
        product_name: str | None = None
        event_code: str | None = None
        if isinstance(meta_obj, Mapping):
            product = meta_obj.get("product")
            if isinstance(product, Mapping):
                product_name = _non_empty_str(product.get("name"))
            event_code = _non_empty_str(meta_obj.get("event_code"))

        tool = normalize_tool_name(product_name or "prowler")

        finding_info = record.get("finding_info")
        fi_uid = (
            _non_empty_str(finding_info.get("uid")) if isinstance(finding_info, Mapping) else None
        )
        fi_title = (
            _non_empty_str(finding_info.get("title")) if isinstance(finding_info, Mapping) else None
        )
        fi_desc = (
            _non_empty_str(finding_info.get("desc")) if isinstance(finding_info, Mapping) else None
        )

        compliance = record.get("compliance")
        comp_control = (
            _non_empty_str(compliance.get("control")) if isinstance(compliance, Mapping) else None
        )

        rule_id = event_code or comp_control or fi_title or "prowler-finding"

        raw_severity = record.get("severity")
        if _has_severity_value(raw_severity):
            severity = _parse_severity(raw_severity)
        elif record.get("severity_id") is not None:
            severity = _parse_ocsf_severity_id(record.get("severity_id"))
        else:
            severity = Severity.MEDIUM

        resource_id: str | None = None
        resources = record.get("resources")
        if isinstance(resources, list):
            for res in resources:
                if isinstance(res, Mapping):
                    resource_id = _non_empty_str(res.get("uid")) or _non_empty_str(res.get("name"))
                    if resource_id is not None:
                        break

        message = (
            _non_empty_str(record.get("status_detail"))
            or _non_empty_str(record.get("message"))
            or fi_desc
            or fi_title
            or rule_id
        )

        cloud = record.get("cloud")
        cloud_provider: str | None = None
        cloud_region: str | None = None
        if isinstance(cloud, Mapping):
            cloud_provider = _non_empty_str(cloud.get("provider"))
            cloud_region = _non_empty_str(cloud.get("region"))

        fallback_anchor: str | None = None
        if resource_id is None and fi_uid is None:
            fallback_anchor = f"{cloud_provider or ''}|{cloud_region or ''}|{message}"

        fingerprint = compute_fingerprint(
            tool,
            rule_id,
            resource_id=resource_id,
            partial_fingerprint=fi_uid,
            file_path=None,
            fallback_anchor=fallback_anchor,
        )
        finding_id = f"{tool}:{rule_id}:{fingerprint[:12]}"

        metadata: dict[str, Any] = {
            "source_format": IngestFormat.PROWLER_OCSF.value,
            "record_index": index,
        }
        if source_posix is not None:
            metadata["source_file"] = source_posix
        if status_code is not None:
            metadata["status_code"] = status_code
        if fi_uid is not None:
            metadata["ocsf_uid"] = fi_uid
        if cloud_provider is not None:
            metadata["cloud_provider"] = cloud_provider
        if cloud_region is not None:
            metadata["region"] = cloud_region

        findings.append(
            FindingIR(
                finding_id=finding_id,
                tool=tool,
                rule_id=rule_id,
                severity=severity,
                message=message,
                fingerprint=fingerprint,
                file_path=None,
                start_line=None,
                resource_id=resource_id,
                controls=map_controls(tool, rule_id),
                metadata=metadata,
            )
        )

    return findings


def _extract_custodian_resource_id(resource: Mapping[str, Any]) -> str | None:
    for key in _CUSTODIAN_RESOURCE_ID_KEYS:
        raw = resource.get(key)
        val = _non_empty_str(raw)
        if val is not None:
            return val
        if key in {"id", "Id"} and isinstance(raw, int) and not isinstance(raw, bool):
            return str(raw)
    return None


def _extract_custodian_policy_severity(obj: Mapping[str, Any]) -> Severity:
    raw_sev = obj.get("severity")
    if not _has_severity_value(raw_sev):
        meta = obj.get("metadata")
        if isinstance(meta, Mapping):
            raw_sev = meta.get("severity")
    return _parse_severity(raw_sev, default=Severity.MEDIUM)


def _parse_custodian_group(
    resources: Sequence[Any],
    *,
    policy_name: str,
    policy_description: str | None,
    policy_severity: Severity,
    source_posix: str | None,
) -> list[FindingIR]:
    tool = "cloud-custodian"
    findings: list[FindingIR] = []

    for index, item in enumerate(resources):
        if not isinstance(item, Mapping):
            continue

        rule_id = (
            _non_empty_str(item.get("c7n:policy"))
            or _non_empty_str(item.get("policy"))
            or policy_name
        )
        resource_id = _extract_custodian_resource_id(item)
        item_sev = item.get("severity")
        severity = (
            _parse_severity(item_sev, default=policy_severity)
            if _has_severity_value(item_sev)
            else policy_severity
        )

        message = (
            _non_empty_str(item.get("message"))
            or policy_description
            or f"Cloud Custodian policy '{rule_id}' matched resource '{resource_id or 'unknown'}'"
        )
        fallback_anchor: str | None = None
        if resource_id is None:
            fallback_anchor = json.dumps(item, sort_keys=True, default=str)
        fingerprint = compute_fingerprint(
            tool,
            rule_id,
            resource_id=resource_id,
            file_path=None,
            fallback_anchor=fallback_anchor,
        )
        finding_id = f"{tool}:{rule_id}:{fingerprint[:12]}"

        metadata: dict[str, Any] = {
            "source_format": IngestFormat.CLOUD_CUSTODIAN.value,
            "resource_index": index,
        }
        if source_posix is not None:
            metadata["source_file"] = source_posix
        matched_filters = item.get("c7n:MatchedFilters")
        if isinstance(matched_filters, list):
            metadata["matched_filters"] = matched_filters

        findings.append(
            FindingIR(
                finding_id=finding_id,
                tool=tool,
                rule_id=rule_id,
                severity=severity,
                message=message,
                fingerprint=fingerprint,
                file_path=None,
                start_line=None,
                resource_id=resource_id,
                controls=map_controls(tool, rule_id),
                metadata=metadata,
            )
        )

    return findings


def parse_cloud_custodian(
    payload: Any,
    *,
    source_path: Path | None = None,
) -> list[FindingIR]:
    """Parse Cloud Custodian JSON output into canonical ``FindingIR`` records."""
    source_posix = normalize_posix_path(str(source_path)) if source_path is not None else None
    default_policy_name = source_path.stem if source_path is not None else "cloud-custodian-policy"

    if isinstance(payload, list):
        return _parse_custodian_group(
            payload,
            policy_name=default_policy_name,
            policy_description=None,
            policy_severity=Severity.MEDIUM,
            source_posix=source_posix,
        )

    if isinstance(payload, Mapping):
        policies = payload.get("policies")
        if isinstance(policies, list):
            findings: list[FindingIR] = []
            for entry in policies:
                if not isinstance(entry, Mapping):
                    continue
                res_list = entry.get("resources")
                if not isinstance(res_list, list):
                    continue
                p_name = _non_empty_str(entry.get("name")) or default_policy_name
                p_desc = _non_empty_str(entry.get("description"))
                p_sev = _extract_custodian_policy_severity(entry)
                findings.extend(
                    _parse_custodian_group(
                        res_list,
                        policy_name=p_name,
                        policy_description=p_desc,
                        policy_severity=p_sev,
                        source_posix=source_posix,
                    )
                )
            return findings

        resources = payload.get("resources")
        if isinstance(resources, list):
            policy_obj = payload.get("policy")
            if isinstance(policy_obj, Mapping):
                p_name = _non_empty_str(policy_obj.get("name")) or default_policy_name
                p_desc = _non_empty_str(policy_obj.get("description"))
                p_sev = _extract_custodian_policy_severity(policy_obj)
            else:
                p_name = (
                    _non_empty_str(policy_obj)
                    or _non_empty_str(payload.get("policy_name"))
                    or _non_empty_str(payload.get("name"))
                    or default_policy_name
                )
                p_desc = _non_empty_str(payload.get("description"))
                p_sev = _extract_custodian_policy_severity(payload)

            return _parse_custodian_group(
                resources,
                policy_name=p_name,
                policy_description=p_desc,
                policy_severity=p_sev,
                source_posix=source_posix,
            )

    raise IngestError("Invalid Cloud Custodian JSON structure")


def _richness_key(finding: FindingIR) -> tuple[int, int, int, int, int, int]:
    return (
        finding.severity.rank,
        int(finding.file_path is not None),
        int(finding.start_line is not None),
        int(finding.resource_id is not None),
        len(finding.controls),
        len(finding.message),
    )


def _sort_key(finding: FindingIR) -> tuple[int, str, str, str, int, str, str]:
    return (
        -finding.severity.rank,
        finding.tool,
        finding.rule_id,
        finding.file_path or "",
        finding.start_line or 0,
        finding.resource_id or "",
        finding.fingerprint,
    )


def _tie_break_key(finding: FindingIR) -> tuple[str, str, str, int, str, tuple[str, ...]]:
    return (
        finding.finding_id,
        finding.file_path or "",
        finding.resource_id or "",
        finding.start_line if finding.start_line is not None else -1,
        finding.message,
        finding.controls,
    )


def _deduplicate_findings(findings: Sequence[FindingIR]) -> list[FindingIR]:
    by_fp: dict[str, FindingIR] = {}
    for finding in findings:
        existing = by_fp.get(finding.fingerprint)
        if existing is None:
            by_fp[finding.fingerprint] = finding
            continue
        new_rank = _richness_key(finding)
        old_rank = _richness_key(existing)
        if new_rank > old_rank or (
            new_rank == old_rank and _tie_break_key(finding) < _tie_break_key(existing)
        ):
            by_fp[finding.fingerprint] = finding

    return sorted(by_fp.values(), key=_sort_key)


def load_findings(paths: Sequence[Path]) -> list[FindingIR]:
    """Load, normalize, and deterministically deduplicate findings from scanner files."""
    collected: list[FindingIR] = []

    for path in paths:
        try:
            raw_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestError(f"Failed to read scanner report '{path}': {exc}") from exc

        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"Invalid JSON in scanner report '{path}': {exc}") from exc

        if payload == []:
            continue

        fmt = detect_format(payload)
        if fmt is IngestFormat.SARIF:
            collected.extend(parse_sarif(payload, source_path=path))
        elif fmt is IngestFormat.PROWLER_OCSF:
            collected.extend(parse_prowler_ocsf(payload, source_path=path))
        elif fmt is IngestFormat.CLOUD_CUSTODIAN:
            collected.extend(parse_cloud_custodian(payload, source_path=path))

    return _deduplicate_findings(collected)


__all__ = [
    "IngestError",
    "IngestFormat",
    "compute_fingerprint",
    "detect_format",
    "load_findings",
    "normalize_posix_path",
    "parse_cloud_custodian",
    "parse_prowler_ocsf",
    "parse_sarif",
]
