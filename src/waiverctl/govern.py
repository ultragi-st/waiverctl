"""Governance, SoD verification, semantic diff, and fail-closed policy gate for waiverctl."""

from __future__ import annotations

import math
import posixpath
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from waiverctl.crypto import ApprovalSignature, verify_exception_signature
from waiverctl.models import (
    DiffMutation,
    DiffMutationKind,
    ExceptionEntry,
    ExceptionEvaluation,
    ExceptionStatus,
    FindingIR,
    GateReport,
    PolicyConfig,
    Severity,
)

SignatureInput = ApprovalSignature | tuple[str, bytes]


_CONFUSABLE_TABLE = str.maketrans(
    {
        # Cyrillic lowercase lookalikes
        "\u0430": "a",
        "\u0432": "b",
        "\u0435": "e",
        "\u043a": "k",
        "\u043c": "m",
        "\u043d": "h",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0442": "t",
        "\u0443": "y",
        "\u0445": "x",
        "\u0455": "s",
        "\u0456": "i",
        "\u0458": "j",
        "\u04bb": "h",
        "\u04cf": "l",
        "\u0501": "d",
        "\u051b": "q",
        "\u051d": "w",
        # Greek lowercase lookalikes
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
    }
)


def _has_invisible_chars(value: str) -> bool:
    """Return True if value contains Unicode Cf (format/zero-width/bidi) characters."""
    return any(unicodedata.category(ch) == "Cf" for ch in value)


def _has_visible_text(value: str) -> bool:
    """Return True if value has at least one non-whitespace, non-Cf/Cc character."""
    return any(
        not ch.isspace() and unicodedata.category(ch) not in ("Cf", "Cc")
        for ch in value
    )


def _norm_identity(identity: str) -> str:
    nfkc = unicodedata.normalize("NFKC", identity)
    cleaned = "".join(
        ch for ch in nfkc if unicodedata.category(ch) != "Cf" and not ch.isspace()
    )
    folded = unicodedata.normalize("NFKC", cleaned.casefold())
    return folded.translate(_CONFUSABLE_TABLE).lstrip("@")


def _norm_path(path: str) -> str:
    raw = path.strip().replace("\\", "/")
    if not raw:
        return ""
    norm = posixpath.normpath(raw)
    if norm == ".":
        return ""
    return norm.lstrip("/")


def _norm_optional_path(path: str | None) -> str | None:
    if path is None:
        return None
    return _norm_path(path)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting '**', '*', and '?' into an anchored regex."""
    norm = _norm_path(pattern)
    tokens: list[str] = ["^"]
    idx = 0
    length = len(norm)
    while idx < length:
        if norm[idx : idx + 3] == "**/":
            tokens.append("(?:.+/)?")
            idx += 3
        elif norm[idx : idx + 3] == "/**":
            tokens.append("(?:/.*)?")
            idx += 3
        elif norm[idx : idx + 2] == "**":
            tokens.append(".*")
            idx += 2
        elif norm[idx] == "*":
            tokens.append("[^/]*")
            idx += 1
        elif norm[idx] == "?":
            tokens.append("[^/]")
            idx += 1
        else:
            tokens.append(re.escape(norm[idx]))
            idx += 1
    tokens.append("$")
    return re.compile("".join(tokens))


def match_glob(path: str, pattern: str) -> bool:
    """Return True if a POSIX-normalized path matches a glob pattern."""
    return _glob_to_regex(pattern).match(_norm_path(path)) is not None


def _expand_glob_witnesses(pattern: str, c1: str, c2: str, repeat_len: int) -> tuple[str, str]:
    """Build maximal and minimal concrete path witnesses for a normalized glob pattern."""
    max_parts: list[str] = []
    min_parts: list[str] = []
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern[idx : idx + 3] == "**/":
            max_parts.append(f"{c1}/{c2}/{c1}/")
            idx += 3
        elif pattern[idx : idx + 3] == "/**":
            max_parts.append(f"/{c1}/{c2}/{c1}")
            idx += 3
        elif pattern[idx : idx + 2] == "**":
            max_parts.append(f"{c1}/{c2}/{c1}")
            idx += 2
        elif pattern[idx] == "*":
            max_parts.append(c1 * repeat_len)
            idx += 1
        elif pattern[idx] == "?":
            max_parts.append(c1)
            min_parts.append(c1)
            idx += 1
        else:
            max_parts.append(pattern[idx])
            min_parts.append(pattern[idx])
            idx += 1
    return "".join(max_parts), "".join(min_parts)


def _glob_is_strictly_broader(broader: str, narrower: str) -> bool:
    norm_broader = _norm_path(broader)
    norm_narrower = _norm_path(narrower)
    if norm_broader == norm_narrower:
        return False

    combined = norm_broader + norm_narrower
    sentinels = [chr(code) for code in range(1, 32) if chr(code) not in combined]
    if len(sentinels) < 2:
        return False
    c1, c2 = sentinels[0], sentinels[1]
    repeat_len = max(len(norm_broader), len(norm_narrower)) + 2

    broader_re = _glob_to_regex(norm_broader)
    narrower_re = _glob_to_regex(norm_narrower)

    narrow_max, narrow_min = _expand_glob_witnesses(norm_narrower, c1, c2, repeat_len)
    if broader_re.match(narrow_max) is None or broader_re.match(narrow_min) is None:
        return False

    broad_max, broad_min = _expand_glob_witnesses(norm_broader, c1, c2, repeat_len)
    return narrower_re.match(broad_max) is None or narrower_re.match(broad_min) is None


def load_exceptions(path: Path) -> list[ExceptionEntry]:
    """Load and validate ExceptionEntry records from a YAML/JSON file."""
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        if "exceptions" not in raw:
            raise ValueError(f"{path}: expected top-level list or mapping with 'exceptions' key")
        items = raw["exceptions"]
    else:
        items = raw

    if not isinstance(items, list):
        raise ValueError(f"{path}: exceptions payload must be a list")

    entries: list[ExceptionEntry] = []
    seen_ids: set[str] = set()
    for item in items:
        entry = ExceptionEntry.model_validate(item)
        if entry.id in seen_ids:
            raise ValueError(f"{path}: duplicate exception id '{entry.id}'")
        seen_ids.add(entry.id)
        entries.append(entry)
    return entries


def load_policy(path: Path) -> PolicyConfig:
    """Load and validate a PolicyConfig from a YAML/JSON file."""
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return PolicyConfig()
    if not isinstance(raw, Mapping):
        raise ValueError(f"{path}: policy payload must be a mapping")
    data: Any = (
        raw["policy"]
        if set(raw.keys()) == {"policy"} and isinstance(raw["policy"], Mapping)
        else raw
    )
    return PolicyConfig.model_validate(data)


def match_finding(entry: ExceptionEntry, finding: FindingIR) -> bool:
    """Return True if an ExceptionEntry's selectors match a FindingIR."""
    if entry.rule_id != finding.rule_id:
        return False
    if entry.tool is not None and entry.tool.strip().lower() != finding.tool.strip().lower():
        return False
    if entry.severity is not None and entry.severity != finding.severity:
        return False
    if entry.fingerprint is not None and entry.fingerprint != finding.fingerprint:
        return False
    if entry.resource_id is not None and entry.resource_id != finding.resource_id:
        return False
    if entry.file_path is not None and (
        finding.file_path is None or _norm_path(finding.file_path) != _norm_path(entry.file_path)
    ):
        return False
    return not (
        entry.path_glob is not None
        and (finding.file_path is None or not match_glob(finding.file_path, entry.path_glob))
    )


def _target_signature(
    entry: ExceptionEntry,
) -> tuple[str | None, str | None, str | None, str | None]:
    return (
        entry.fingerprint,
        _norm_optional_path(entry.file_path),
        entry.resource_id,
        _norm_optional_path(entry.path_glob),
    )


def _format_targets(entry: ExceptionEntry) -> str:
    parts: list[str] = []
    if entry.fingerprint is not None:
        parts.append(f"fingerprint={entry.fingerprint}")
    if entry.file_path is not None:
        parts.append(f"file_path={_norm_path(entry.file_path)}")
    if entry.resource_id is not None:
        parts.append(f"resource_id={entry.resource_id}")
    if entry.path_glob is not None:
        parts.append(f"path_glob={_norm_path(entry.path_glob)}")
    return ", ".join(parts)


def _targets_strictly_narrower(base: ExceptionEntry, head: ExceptionEntry) -> bool:
    """Return True iff head's target selectors are strictly narrower than base's (fail-closed)."""
    if _target_signature(base) == _target_signature(head):
        return False

    # Existing exact constraints cannot be dropped or altered to a different target.
    if base.fingerprint is not None and head.fingerprint != base.fingerprint:
        return False
    if base.resource_id is not None and head.resource_id != base.resource_id:
        return False
    if base.file_path is not None and (
        head.file_path is None or _norm_path(head.file_path) != _norm_path(base.file_path)
    ):
        return False

    tightened = False
    if base.fingerprint is None and head.fingerprint is not None:
        tightened = True
    if base.resource_id is None and head.resource_id is not None:
        tightened = True
    if base.file_path is None and head.file_path is not None:
        tightened = True

    # Handle path_glob transitions carefully (fail-closed when dropping path_glob).
    if base.path_glob is not None and head.path_glob is None:
        # Replacing a path_glob only narrows scope if constrained to a concrete file_path
        # inside the old glob; dropping path_glob for resource_id/fingerprint widens scope.
        if head.file_path is None or not match_glob(head.file_path, base.path_glob):
            return False
        tightened = True
    elif base.path_glob is not None and head.path_glob is not None:
        if _norm_path(base.path_glob) != _norm_path(head.path_glob):
            if _glob_is_strictly_broader(base.path_glob, head.path_glob):
                tightened = True
            else:
                return False
    elif base.path_glob is None and head.path_glob is not None:
        # Adding path_glob while keeping all existing exact constraints is an extra AND filter.
        tightened = True

    return tightened


def _index_by_id(entries: Sequence[ExceptionEntry], label: str) -> dict[str, ExceptionEntry]:
    indexed: dict[str, ExceptionEntry] = {}
    for entry in entries:
        if entry.id in indexed:
            raise ValueError(f"duplicate exception id '{entry.id}' in {label}")
        indexed[entry.id] = entry
    return indexed


def diff_exceptions(
    base: Sequence[ExceptionEntry],
    head: Sequence[ExceptionEntry],
) -> list[DiffMutation]:
    """Compute semantic diff mutations between base and head exception lists."""
    base_by_id = _index_by_id(base, "base")
    head_by_id = _index_by_id(head, "head")
    mutations: list[DiffMutation] = []

    for exc_id in sorted(set(base_by_id) | set(head_by_id)):
        old = base_by_id.get(exc_id)
        new = head_by_id.get(exc_id)

        if old is None and new is not None:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.ADD,
                    summary=f"added exception for rule {new.rule_id} ({_format_targets(new)})",
                )
            )
            continue

        if old is not None and new is None:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.REMOVE,
                    summary=f"removed exception for rule {old.rule_id}",
                )
            )
            continue

        assert old is not None and new is not None

        # 1. TTL changes (effective expiration accounts for renewals).
        old_exp = old.effective_expires_at
        new_exp = new.effective_expires_at
        if new_exp > old_exp:
            before_str = _format_utc(old_exp)
            after_str = _format_utc(new_exp)
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.EXTEND_TTL,
                    field="expires_at",
                    before=before_str,
                    after=after_str,
                    summary=f"extended expiration from {before_str} to {after_str}",
                )
            )
        elif new_exp < old_exp:
            before_str = _format_utc(old_exp)
            after_str = _format_utc(new_exp)
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.SHORTEN_TTL,
                    field="expires_at",
                    before=before_str,
                    after=after_str,
                    summary=f"shortened expiration from {before_str} to {after_str}",
                )
            )

        if new.created_at > old.created_at:
            before_str = _format_utc(old.created_at)
            after_str = _format_utc(new.created_at)
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.EXTEND_TTL,
                    field="created_at",
                    before=before_str,
                    after=after_str,
                    summary=f"shifted created_at forward from {before_str} to {after_str}",
                )
            )
        elif new.created_at < old.created_at:
            before_str = _format_utc(old.created_at)
            after_str = _format_utc(new.created_at)
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.UPDATE_METADATA,
                    field="created_at",
                    before=before_str,
                    after=after_str,
                    summary=f"updated created_at from {before_str} to {after_str}",
                )
            )

        if new.renewal_count < old.renewal_count:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.EXTEND_TTL,
                    field="renewals",
                    before=str(old.renewal_count),
                    after=str(new.renewal_count),
                    summary=(
                        f"removed renewal history ({old.renewal_count} -> {new.renewal_count})"
                    ),
                )
            )

        # 2. max_matches changes.
        if new.max_matches > old.max_matches:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.RAISE_MAX_MATCHES,
                    field="max_matches",
                    before=str(old.max_matches),
                    after=str(new.max_matches),
                    summary=f"raised max_matches from {old.max_matches} to {new.max_matches}",
                )
            )
        elif new.max_matches < old.max_matches:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.LOWER_MAX_MATCHES,
                    field="max_matches",
                    before=str(old.max_matches),
                    after=str(new.max_matches),
                    summary=f"lowered max_matches from {old.max_matches} to {new.max_matches}",
                )
            )

        # 3. Scope changes: rule_id, tool, severity, and target selectors.
        if old.rule_id != new.rule_id:
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=DiffMutationKind.WIDEN_SCOPE,
                    field="rule_id",
                    before=old.rule_id,
                    after=new.rule_id,
                    summary=f"changed rule_id from {old.rule_id} to {new.rule_id}",
                )
            )

        old_tool = old.tool.strip().lower() if old.tool is not None else None
        new_tool = new.tool.strip().lower() if new.tool is not None else None
        if old_tool != new_tool:
            kind = (
                DiffMutationKind.NARROW_SCOPE
                if old_tool is None and new_tool is not None
                else DiffMutationKind.WIDEN_SCOPE
            )
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=kind,
                    field="tool",
                    before=old.tool,
                    after=new.tool,
                    summary=f"changed tool scope from {old.tool!r} to {new.tool!r}",
                )
            )

        if old.severity != new.severity:
            sev_kind = (
                DiffMutationKind.NARROW_SCOPE
                if old.severity is None and new.severity is not None
                else DiffMutationKind.WIDEN_SCOPE
            )
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=sev_kind,
                    field="severity",
                    before=old.severity.value if old.severity else None,
                    after=new.severity.value if new.severity else None,
                    summary=f"changed severity scope from {old.severity} to {new.severity}",
                )
            )

        if _target_signature(old) != _target_signature(new):
            target_kind = (
                DiffMutationKind.NARROW_SCOPE
                if _targets_strictly_narrower(old, new)
                else DiffMutationKind.WIDEN_SCOPE
            )
            direction = "narrowed" if target_kind is DiffMutationKind.NARROW_SCOPE else "widened"
            mutations.append(
                DiffMutation(
                    exception_id=exc_id,
                    kind=target_kind,
                    field="scope",
                    before=_format_targets(old),
                    after=_format_targets(new),
                    summary=(
                        f"{direction} target scope: "
                        f"[{_format_targets(old)}] -> [{_format_targets(new)}]"
                    ),
                )
            )

        # 4. Metadata updates.
        metadata_fields: tuple[tuple[str, Any, Any], ...] = (
            ("justification", old.justification, new.justification),
            ("compensating_control", old.compensating_control, new.compensating_control),
            ("ticket", old.ticket, new.ticket),
            ("controls", ",".join(old.controls), ",".join(new.controls)),
            ("requester", old.requester, new.requester),
            ("approver", old.approver, new.approver),
            ("signature_ref", old.signature_ref, new.signature_ref),
        )
        for field_name, before_val, after_val in metadata_fields:
            if before_val != after_val:
                mutations.append(
                    DiffMutation(
                        exception_id=exc_id,
                        kind=DiffMutationKind.UPDATE_METADATA,
                        field=field_name,
                        before=None if before_val is None else str(before_val),
                        after=None if after_val is None else str(after_val),
                        summary=f"updated metadata field '{field_name}'",
                    )
                )

    return mutations


def _check_wildcards(entry: ExceptionEntry) -> list[str]:
    """Detect forbidden wildcard patterns in an exception entry."""
    violations: list[str] = []
    non_glob_fields: tuple[tuple[str, str | None], ...] = (
        ("rule_id", entry.rule_id),
        ("tool", entry.tool),
        ("fingerprint", entry.fingerprint),
        ("resource_id", entry.resource_id),
        ("file_path", entry.file_path),
    )
    for field_name, value in non_glob_fields:
        if value is not None and ("*" in value or "?" in value):
            violations.append(f"wildcard forbidden in '{field_name}': {value!r}")

    if entry.path_glob is not None:
        norm = _norm_path(entry.path_glob)
        if not norm or all(ch in "*?/." for ch in norm):
            violations.append(f"blanket wildcard forbidden in 'path_glob': {entry.path_glob!r}")
    return violations


def _resolve_signature(
    entry: ExceptionEntry,
    signatures: Mapping[str, SignatureInput] | None,
) -> tuple[str, bytes] | None:
    if signatures is None:
        return None
    raw = signatures.get(entry.id)
    if raw is None and entry.signature_ref is not None:
        raw = signatures.get(entry.signature_ref)
    if raw is None:
        return None
    if isinstance(raw, ApprovalSignature):
        return raw.signature, raw.public_key_pem
    return raw


def _max_ttl_for_entry(
    entry: ExceptionEntry,
    matched: Sequence[FindingIR],
    policy: PolicyConfig,
) -> int:
    if entry.severity is not None:
        effective_sev = entry.severity
    elif matched:
        effective_sev = max((f.severity for f in matched), key=lambda s: s.rank)
    else:
        # Fail-closed when severity is unknown and no findings matched.
        effective_sev = Severity.CRITICAL

    sev_cap = policy.max_ttl_days.get(effective_sev)
    if sev_cap is None:
        sev_cap = min(policy.max_ttl_days.values()) if policy.max_ttl_days else 14
    if entry.path_glob is not None:
        return min(sev_cap, policy.glob_max_ttl_days)
    return sev_cap


def _evaluate_single_exception(
    entry: ExceptionEntry,
    matched: Sequence[FindingIR],
    policy: PolicyConfig,
    *,
    eval_now: datetime,
    is_risk_increasing: bool,
    pr_author: str | None,
    pr_approvers: Sequence[str],
    signatures: Mapping[str, SignatureInput] | None,
) -> ExceptionEvaluation:
    sod_errors: list[str] = []
    policy_errors: list[str] = []
    reasons: list[str] = []

    allowed_set = {_norm_identity(a) for a in policy.allowed_approvers}
    norm_requester = _norm_identity(entry.requester)
    raw_approver_norm = _norm_identity(entry.approver) if entry.approver is not None else ""
    norm_approver = raw_approver_norm if raw_approver_norm else None

    # 1. Cryptographic signature verification (verified whenever supplied or required).
    sig_pair = _resolve_signature(entry, signatures)
    signature_verified = False
    if sig_pair is not None:
        sig_b64, pub_pem = sig_pair
        signature_verified = verify_exception_signature(entry, sig_b64, pub_pem)
        if not signature_verified:
            sod_errors.append("invalid cryptographic approval signature")
    elif policy.require_signature:
        sod_errors.append("missing required cryptographic approval signature")

    # 2. Segregation of Duties (SoD) checks.
    if policy.require_sod:
        if _has_invisible_chars(entry.requester):
            sod_errors.append("requester contains forbidden invisible Unicode characters")
        if entry.approver is not None and _has_invisible_chars(entry.approver):
            sod_errors.append("approver contains forbidden invisible Unicode characters")

        if norm_approver is None:
            sod_errors.append("missing approver (SoD required)")
        else:
            if norm_approver == norm_requester:
                sod_errors.append(
                    f"self-approval forbidden: requester '{entry.requester}' "
                    "cannot approve own exception"
                )
            if allowed_set and norm_approver not in allowed_set:
                sod_errors.append(
                    f"approver '{entry.approver}' is not in policy allowed_approvers"
                )

        for idx, renewal in enumerate(entry.renewals, start=1):
            if _has_invisible_chars(renewal.requester) or _has_invisible_chars(renewal.approver):
                sod_errors.append(
                    f"renewal #{idx} identity contains forbidden invisible Unicode characters"
                )
            r_req = _norm_identity(renewal.requester)
            r_app = _norm_identity(renewal.approver)
            if not r_app:
                sod_errors.append(f"renewal #{idx} missing approver (SoD required)")
            if r_req == r_app:
                sod_errors.append(
                    f"renewal #{idx} self-approval forbidden: "
                    f"requester '{renewal.requester}' == approver"
                )
            if allowed_set and r_app not in allowed_set:
                sod_errors.append(
                    f"renewal #{idx} approver '{renewal.approver}' "
                    "is not in policy allowed_approvers"
                )

        if pr_author is not None:
            norm_pr_author = _norm_identity(pr_author)
            if not norm_pr_author:
                sod_errors.append("PR author cannot be empty or whitespace-only")
            else:
                if _has_invisible_chars(pr_author):
                    sod_errors.append("PR author contains forbidden invisible Unicode characters")
                if norm_approver is not None and norm_pr_author == norm_approver:
                    sod_errors.append(
                        f"PR author '{pr_author}' cannot act as exception approver"
                    )
                for idx, renewal in enumerate(entry.renewals, start=1):
                    if norm_pr_author == _norm_identity(renewal.approver):
                        sod_errors.append(
                            f"PR author '{pr_author}' cannot act as renewal #{idx} approver"
                        )
                if is_risk_increasing:
                    independent_pr_approvers = [
                        a
                        for a in pr_approvers
                        if not _has_invisible_chars(a)
                        and _norm_identity(a)
                        and _norm_identity(a) != norm_pr_author
                        and _norm_identity(a) != norm_requester
                        and (not allowed_set or _norm_identity(a) in allowed_set)
                    ]
                    if not independent_pr_approvers:
                        sod_errors.append(
                            f"risk-increasing change by PR author '{pr_author}' "
                            "requires independent PR approver"
                        )
                elif pr_approvers:
                    independent_pr_approvers = [
                        a
                        for a in pr_approvers
                        if not _has_invisible_chars(a)
                        and _norm_identity(a)
                        and _norm_identity(a) != norm_pr_author
                        and _norm_identity(a) != norm_requester
                        and (not allowed_set or _norm_identity(a) in allowed_set)
                    ]
                    if not independent_pr_approvers:
                        sod_errors.append(
                            f"no independent authorized PR approver distinct from '{pr_author}'"
                        )

    sod_verified = (
        len(sod_errors) == 0
        and norm_approver is not None
        and norm_approver != norm_requester
        and (not allowed_set or norm_approver in allowed_set)
        and (not policy.require_signature or signature_verified)
    )

    # 3. Governance policy checks (wildcards, TTL caps, renewals, ticket, compensating control).
    if policy.forbid_wildcards:
        policy_errors.extend(_check_wildcards(entry))

    max_ttl_days = _max_ttl_for_entry(entry, matched, policy)
    max_ttl_delta = timedelta(days=max_ttl_days)
    if entry.created_at > eval_now:
        policy_errors.append(
            f"created_at ({_format_utc(entry.created_at)}) is in the future "
            f"(evaluated at {_format_utc(eval_now)})"
        )
    initial_ttl = entry.expires_at - entry.created_at
    if initial_ttl > max_ttl_delta:
        policy_errors.append(
            f"initial TTL ({initial_ttl.total_seconds() / 86400:.1f}d) exceeds max {max_ttl_days}d"
        )
    expected_prev = entry.expires_at
    for idx, renewal in enumerate(entry.renewals, start=1):
        if renewal.renewed_at > eval_now:
            policy_errors.append(
                f"renewal #{idx} renewed_at ({_format_utc(renewal.renewed_at)}) is in the future "
                f"(evaluated at {_format_utc(eval_now)})"
            )
        if renewal.previous_expires_at != expected_prev:
            policy_errors.append(
                f"renewal #{idx} previous_expires_at ({_format_utc(renewal.previous_expires_at)}) "
                f"does not match prior expiration ({_format_utc(expected_prev)})"
            )
        expected_prev = renewal.new_expires_at
        renewal_delta = renewal.new_expires_at - renewal.previous_expires_at
        if renewal_delta > max_ttl_delta:
            days_val = renewal_delta.total_seconds() / 86400
            policy_errors.append(
                f"renewal #{idx} TTL ({days_val:.1f}d) exceeds max {max_ttl_days}d"
            )

    total_ttl = entry.effective_expires_at - entry.created_at
    if total_ttl > max_ttl_delta:
        policy_errors.append(
            f"total effective TTL ({total_ttl.total_seconds() / 86400:.1f}d) "
            f"exceeds max {max_ttl_days}d"
        )

    if entry.renewal_count > policy.max_renewals:
        policy_errors.append(
            f"renewal count ({entry.renewal_count}) exceeds "
            f"policy max_renewals ({policy.max_renewals})"
        )

    if policy.require_compensating_control and not _has_visible_text(entry.compensating_control):
        policy_errors.append("missing required compensating_control")

    if policy.require_ticket and not _has_visible_text(entry.ticket):
        policy_errors.append("missing required ticket reference")

    # 4. Expiration, scope-creep, and orphan detection.
    effective_exp = entry.effective_expires_at
    delta_seconds = (effective_exp - eval_now).total_seconds()
    days_remaining = math.floor(delta_seconds / 86400)
    is_expired = effective_exp <= eval_now
    is_scope_creep = len(matched) > entry.max_matches
    is_orphaned = len(matched) == 0

    reasons.extend(sod_errors)
    reasons.extend(policy_errors)
    if is_expired:
        reasons.append(f"exception expired at {_format_utc(effective_exp)}")
    if is_scope_creep:
        reasons.append(
            f"scope creep: matched {len(matched)} findings, "
            f"exceeding max_matches={entry.max_matches}"
        )
    if is_orphaned:
        reasons.append("orphaned exception: matched 0 findings")

    # 5. Deterministic fail-closed status precedence.
    if sod_errors:
        status = ExceptionStatus.INVALID_SOD
    elif policy_errors:
        status = ExceptionStatus.POLICY_VIOLATION
    elif is_expired:
        status = ExceptionStatus.EXPIRED
    elif is_scope_creep:
        status = ExceptionStatus.SCOPE_CREEP
    elif is_orphaned:
        status = ExceptionStatus.ORPHANED
    elif days_remaining <= policy.expiring_soon_days:
        status = ExceptionStatus.EXPIRING_SOON
        reasons.append(
            f"exception expires in {days_remaining}d (threshold: {policy.expiring_soon_days}d)"
        )
    else:
        status = ExceptionStatus.ACTIVE

    return ExceptionEvaluation(
        exception_id=entry.id,
        status=status,
        matched_finding_ids=tuple(f.finding_id for f in matched),
        reasons=tuple(reasons),
        days_remaining=days_remaining,
        sod_verified=sod_verified,
        signature_verified=signature_verified,
    )


def evaluate_gate(
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    policy: PolicyConfig,
    *,
    now: datetime | None = None,
    base_exceptions: Sequence[ExceptionEntry] | None = None,
    pr_author: str | None = None,
    pr_approvers: Sequence[str] = (),
    signatures: Mapping[str, SignatureInput] | None = None,
) -> GateReport:
    """Evaluate findings against exceptions and policy, returning a fail-closed GateReport."""
    eval_now = datetime.now(UTC) if now is None else now
    if eval_now.tzinfo is None or eval_now.utcoffset() is None:
        raise ValueError("now must be timezone-aware (UTC required)")
    eval_now = eval_now.astimezone(UTC)

    mutations: tuple[DiffMutation, ...] = (
        tuple(diff_exceptions(base_exceptions, exceptions))
        if base_exceptions is not None
        else ()
    )
    risk_increasing_ids = {m.exception_id for m in mutations if m.is_risk_increasing}

    policy_violations: list[str] = []
    warnings: list[str] = []

    seen_ids: set[str] = set()
    for entry in exceptions:
        if entry.id in seen_ids:
            policy_violations.append(f"duplicate exception id '{entry.id}'")
        seen_ids.add(entry.id)

    evaluations: list[ExceptionEvaluation] = []
    suppressed_finding_ids: set[str] = set()

    for entry in exceptions:
        matched = [f for f in findings if match_finding(entry, f)]
        evaluation = _evaluate_single_exception(
            entry,
            matched,
            policy,
            eval_now=eval_now,
            is_risk_increasing=entry.id in risk_increasing_ids,
            pr_author=pr_author,
            pr_approvers=pr_approvers,
            signatures=signatures,
        )
        evaluations.append(evaluation)

        if evaluation.status.is_valid_for_suppression:
            suppressed_finding_ids.update(evaluation.matched_finding_ids)

        if evaluation.status in (
            ExceptionStatus.INVALID_SOD,
            ExceptionStatus.POLICY_VIOLATION,
            ExceptionStatus.SCOPE_CREEP,
        ):
            detail = "; ".join(evaluation.reasons)
            policy_violations.append(f"[{entry.id}] {evaluation.status.value}: {detail}")
        elif evaluation.status is ExceptionStatus.EXPIRED:
            warnings.append(f"[{entry.id}] expired at {_format_utc(entry.effective_expires_at)}")
        elif evaluation.status is ExceptionStatus.ORPHANED:
            msg = f"[{entry.id}] orphaned exception (0 matched findings)"
            if policy.fail_on_orphans:
                policy_violations.append(msg)
            else:
                warnings.append(msg)
        elif evaluation.status is ExceptionStatus.EXPIRING_SOON:
            warnings.append(
                f"[{entry.id}] expiring soon ({evaluation.days_remaining}d remaining)"
            )

    unwaived_findings = tuple(f for f in findings if f.finding_id not in suppressed_finding_ids)
    suppressed_count = len(findings) - len(unwaived_findings)

    blocking_severities = set(policy.fail_on_severities)
    has_blocking_unwaived = any(f.severity in blocking_severities for f in unwaived_findings)
    passed = (len(policy_violations) == 0) and not has_blocking_unwaived

    return GateReport(
        evaluated_at=eval_now,
        passed=passed,
        total_findings=len(findings),
        suppressed_findings=suppressed_count,
        unwaived_findings=unwaived_findings,
        evaluations=tuple(evaluations),
        mutations=mutations,
        policy_violations=tuple(policy_violations),
        warnings=tuple(warnings),
    )


__all__ = [
    "SignatureInput",
    "diff_exceptions",
    "evaluate_gate",
    "load_exceptions",
    "load_policy",
    "match_finding",
    "match_glob",
]
