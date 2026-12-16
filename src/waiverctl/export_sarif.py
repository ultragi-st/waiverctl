"""Deterministic OASIS SARIF 2.1.0 suppression exporter for waiverctl."""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any

from waiverctl.models import ExceptionEntry, ExceptionEvaluation, FindingIR, GateReport


def _normalize_path(path: str | None) -> str | None:
    """Normalize a file path or URI to a comparable POSIX relative form."""
    if path is None:
        return None
    normalized = path.strip().replace("\\", "/")
    if normalized.startswith("file:///"):
        normalized = normalized[8:]
    elif normalized.startswith("file://"):
        normalized = normalized[7:]
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or None


def _normalize_tool(tool: str | None) -> str:
    """Normalize scanner tool names for case-insensitive matching."""
    if not tool:
        return ""
    return tool.strip().lower()


def _extract_result_location(
    result: Mapping[str, Any],
) -> tuple[str | None, int | None, str | None]:
    """Extract normalized (file_path, start_line, resource_id) from a SARIF result."""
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
                    uri = artifact.get("uri")
                    if isinstance(uri, str):
                        file_path = _normalize_path(uri)
                region = phys.get("region")
                if isinstance(region, Mapping):
                    line = region.get("startLine")
                    if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
                        start_line = line

            logical = first_loc.get("logicalLocations")
            if isinstance(logical, list) and logical:
                first_logical = logical[0]
                if isinstance(first_logical, Mapping):
                    fqn = first_logical.get("fullyQualifiedName") or first_logical.get("name")
                    if isinstance(fqn, str) and fqn.strip():
                        resource_id = fqn.strip()

    return file_path, start_line, resource_id


def _extract_result_fingerprints(result: Mapping[str, Any]) -> set[str]:
    """Collect all string fingerprint values declared on a SARIF result."""
    values: set[str] = set()
    for key in ("fingerprints", "partialFingerprints"):
        fp_map = result.get(key)
        if isinstance(fp_map, Mapping):
            for val in fp_map.values():
                if isinstance(val, str) and val.strip():
                    values.add(val.strip())
    return values


def _extract_result_rule_id(result: Mapping[str, Any]) -> str:
    """Extract rule identifier from a SARIF result."""
    rule_id = result.get("ruleId")
    if isinstance(rule_id, str) and rule_id.strip():
        return rule_id.strip()
    rule = result.get("rule")
    if isinstance(rule, Mapping):
        nested_id = rule.get("id")
        if isinstance(nested_id, str) and nested_id.strip():
            return nested_id.strip()
    return ""


def _extract_run_tool_name(run: Mapping[str, Any]) -> str:
    """Extract normalized driver tool name from a SARIF run."""
    tool = run.get("tool")
    if isinstance(tool, Mapping):
        driver = tool.get("driver")
        if isinstance(driver, Mapping):
            name = driver.get("name")
            if isinstance(name, str):
                return _normalize_tool(name)
    return ""


def _match_finding_to_result(
    run_idx: int,
    result_idx: int,
    run_tool: str,
    result: Mapping[str, Any],
    findings: Sequence[FindingIR],
) -> list[FindingIR]:
    """Deterministically match a SARIF result to its corresponding FindingIR record(s)."""
    rule_id = _extract_result_rule_id(result)
    file_path, start_line, resource_id = _extract_result_location(result)

    def _tool_matches(finding_tool: str) -> bool:
        norm_f = _normalize_tool(finding_tool)
        if not run_tool or not norm_f:
            return True
        return norm_f == run_tool or norm_f in run_tool or run_tool in norm_f

    # 1. Exact fingerprint / partial_fingerprint match in result fingerprints / partialFingerprints.
    result_fps = _extract_result_fingerprints(result)
    if result_fps:
        by_fp = [
            f
            for f in findings
            if (
                f.fingerprint in result_fps
                or (
                    isinstance(f.metadata.get("partial_fingerprint"), str)
                    and f.metadata["partial_fingerprint"].strip() in result_fps
                )
            )
            and (not rule_id or f.rule_id == rule_id)
            and _tool_matches(f.tool)
        ]
        if by_fp:
            return sorted(by_fp, key=lambda f: f.finding_id)

    if not rule_id:
        return []

    candidates = [
        f for f in findings if f.rule_id == rule_id and _tool_matches(f.tool)
    ]
    if not candidates:
        return []

    # 2. Explicit SARIF coordinate metadata (if populated by ingestion), constrained by
    #    (tool, rule_id) and normalized file_path (and resource_id) when present.
    by_coord = [
        f
        for f in candidates
        if (
            (
                f.metadata.get("sarif_run_index") == run_idx
                and f.metadata.get("sarif_result_index") == result_idx
            )
            or (
                f.metadata.get("run_index") == run_idx
                and f.metadata.get("result_index") == result_idx
            )
        )
        and (file_path is None or _normalize_path(f.file_path) == file_path)
        and (resource_id is None or f.resource_id is None or f.resource_id == resource_id)
    ]
    if by_coord:
        return sorted(by_coord, key=lambda f: f.finding_id)

    # 3. Exact (tool, rule_id, file_path, start_line) match.

    if file_path is not None:
        by_path_line = [
            f
            for f in candidates
            if _normalize_path(f.file_path) == file_path
            and (start_line is None or f.start_line is None or f.start_line == start_line)
        ]
        if by_path_line:
            return sorted(by_path_line, key=lambda f: f.finding_id)

    # 4. Match by resource_id / logical location.
    if resource_id is not None:
        by_resource = [f for f in candidates if f.resource_id == resource_id]
        if by_resource:
            return sorted(by_resource, key=lambda f: f.finding_id)

    # 5. If only one candidate shares (tool, rule_id) and neither has conflicting locations.
    if len(candidates) == 1 and file_path is None and resource_id is None:
        return candidates

    return []


def _build_suppression(
    exc: ExceptionEntry,
    evaluation: ExceptionEvaluation,
) -> dict[str, Any]:
    """Construct a standards-compliant OASIS SARIF 2.1.0 external suppression object."""
    expires_iso = exc.effective_expires_at.isoformat()
    approver_label = exc.approver or "unassigned"
    ticket_label = exc.ticket or "none"
    justification = (
        f"[{exc.id}] {exc.justification} "
        f"(approver={approver_label}, expires_at={expires_iso}, ticket={ticket_label})"
    )
    return {
        "kind": "external",
        "status": "accepted",
        "justification": justification,
        "properties": {
            "waiverctl": {
                "exception_id": exc.id,
                "status": evaluation.status.value,
                "requester": exc.requester,
                "approver": exc.approver,
                "expires_at": expires_iso,
                "ticket": exc.ticket,
                "compensating_control": exc.compensating_control,
                "sod_verified": evaluation.sod_verified,
                "signature_verified": evaluation.signature_verified,
                "controls": list(exc.controls),
            }
        },
    }


def enrich_sarif(
    raw_sarif: dict[str, Any],
    findings: Sequence[FindingIR],
    report: GateReport,
    exceptions_by_id: Mapping[str, ExceptionEntry],
) -> dict[str, Any]:
    """Return a deep-copied SARIF 2.1.0 document enriched with valid waiver suppressions.

    Only evaluations whose status satisfies ``ExceptionStatus.is_valid_for_suppression``
    (``ACTIVE`` or ``EXPIRING_SOON``) inject SARIF ``suppressions[]`` entries. Expired,
    invalid, orphaned, or scope-creeping waivers leave results unsuppressed.
    """
    enriched: dict[str, Any] = copy.deepcopy(raw_sarif)

    # Map finding_id -> sorted list of (ExceptionEntry, ExceptionEvaluation) for valid waivers only.
    valid_waivers_by_finding: dict[str, list[tuple[ExceptionEntry, ExceptionEvaluation]]] = {}
    for evaluation in sorted(report.evaluations, key=lambda e: e.exception_id):
        if not evaluation.status.is_valid_for_suppression:
            continue
        exc = exceptions_by_id.get(evaluation.exception_id)
        if exc is None:
            continue
        for fid in evaluation.matched_finding_ids:
            valid_waivers_by_finding.setdefault(fid, []).append((exc, evaluation))

    runs = enriched.get("runs")
    if not isinstance(runs, list):
        return enriched

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        run_tool = _extract_run_tool_name(run)
        results = run.get("results")
        if not isinstance(results, list):
            continue

        for result_idx, result in enumerate(results):
            if not isinstance(result, dict):
                continue
            matched_findings = _match_finding_to_result(
                run_idx, result_idx, run_tool, result, findings
            )

            # Collect unique valid waivers applicable to this SARIF result, sorted by exception_id.
            waivers_for_result: dict[str, tuple[ExceptionEntry, ExceptionEvaluation]] = {}
            for finding in matched_findings:
                for exc, evaluation in valid_waivers_by_finding.get(finding.finding_id, ()):
                    waivers_for_result[exc.id] = (exc, evaluation)

            existing_suppressions = result.get("suppressions")
            preserved: list[dict[str, Any]] = []
            had_waiverctl_suppression = False
            if isinstance(existing_suppressions, list):
                for sup in existing_suppressions:
                    if not isinstance(sup, dict):
                        continue
                    props = sup.get("properties")
                    if isinstance(props, Mapping) and "waiverctl" in props:
                        had_waiverctl_suppression = True
                        continue
                    preserved.append(sup)

            if not waivers_for_result:
                if had_waiverctl_suppression:
                    if preserved:
                        result["suppressions"] = preserved
                    else:
                        result.pop("suppressions", None)
                continue

            injected = [
                _build_suppression(exc, evaluation)
                for _, (exc, evaluation) in sorted(waivers_for_result.items())
            ]
            result["suppressions"] = preserved + injected

    return enriched
