"""Command-line interface for waiverctl.

Subcommands:
- ``gate``: Evaluate scanner findings against exceptions and policy (fail-closed).
- ``sign``: Generate Ed25519 keypairs, sign exception approvals, or verify signatures.
- ``compile``: Emit SARIF 2.1.0, NIST OSCAL 1.1.2 AR + POA&M, audit registers, and DSSE envelope.
- ``diff``: Compute semantic risk-delta diffs between base and head exception manifests.
- ``crosswalk``: Map scanner rules or findings to SOC 2 / ISO 27001 / NIST 800-53 / DORA controls.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

from waiverctl import __version__
from waiverctl.crosswalk import map_controls, normalize_tool_name
from waiverctl.crypto import (
    ApprovalSignature,
    create_evidence_envelope,
    exception_digest,
    generate_ed25519_keypair,
    load_private_key,
    sign_exception,
    verify_exception_signature,
)
from waiverctl.export_audit import build_audit_json, render_audit_markdown
from waiverctl.export_oscal import build_oscal_bundle, validate_oscal_bundle
from waiverctl.export_sarif import enrich_sarif
from waiverctl.govern import (
    SignatureInput,
    diff_exceptions,
    evaluate_gate,
    load_exceptions,
    load_policy,
)
from waiverctl.ingest import IngestError, IngestFormat, detect_format, load_findings
from waiverctl.models import ExceptionEntry, FindingIR, GateReport, PolicyConfig

_DEMO_SCANNER_FILES: tuple[str, ...] = (
    "checkov.sarif.json",
    "trivy.sarif.json",
    "prowler.ocsf.json",
    "custodian.json",
)


def _find_examples_dir() -> Path:
    """Locate the bundled ``examples/`` directory relative to CWD or package root."""
    candidates = [
        Path.cwd() / "examples",
        Path(__file__).resolve().parents[2] / "examples",
    ]
    for candidate in candidates:
        if candidate.is_dir() and (candidate / "exceptions.yml").is_file():
            return candidate
    raise FileNotFoundError(
        "Could not locate 'examples/' directory (expected exceptions.yml and scanner fixtures)."
    )


def _resolve_demo_inputs() -> tuple[list[Path], Path, Path]:
    """Return ``(finding_paths, exceptions_path, policy_path)`` from ``examples/``."""
    examples_dir = _find_examples_dir()
    finding_paths = [
        examples_dir / name for name in _DEMO_SCANNER_FILES if (examples_dir / name).is_file()
    ]
    if not finding_paths:
        raise FileNotFoundError(f"No demo scanner fixtures found in {examples_dir}")
    exceptions_path = examples_dir / "exceptions.yml"
    policy_path = examples_dir / "policy.yml"
    return finding_paths, exceptions_path, policy_path


def _parse_utc_timestamp(raw: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string (accepting trailing 'Z')."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"Timestamp must include timezone offset (e.g. Z): {raw!r}")
    return parsed.astimezone(UTC)


def _dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _load_signatures_map(
    signatures_path: Path | None,
    public_key_path: Path | None = None,
) -> dict[str, SignatureInput] | None:
    """Load detached approval signatures from a JSON file."""
    if signatures_path is None:
        return None

    raw_data: Any = json.loads(signatures_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, Mapping):
        raise ValueError(f"{signatures_path}: signatures file must be a JSON object")

    fallback_pub_pem: bytes | None = (
        public_key_path.read_bytes() if public_key_path is not None else None
    )
    sig_map: dict[str, SignatureInput] = {}
    for exc_id, entry in raw_data.items():
        if not isinstance(exc_id, str):
            continue
        if isinstance(entry, str):
            if fallback_pub_pem is None:
                raise ValueError(
                    f"{signatures_path}: entry '{exc_id}' has no public key; pass --public-key"
                )
            sig_map[exc_id] = ApprovalSignature(signature=entry, public_key_pem=fallback_pub_pem)
        elif isinstance(entry, Mapping):
            sig_b64 = entry.get("signature")
            if not isinstance(sig_b64, str) or not sig_b64.strip():
                raise ValueError(f"{signatures_path}: entry '{exc_id}' missing 'signature'")
            pub_pem_str = entry.get("public_key_pem")
            pub_key_file = entry.get("public_key_file")
            pub_bytes: bytes | None = None
            if isinstance(pub_pem_str, str) and pub_pem_str.strip():
                pub_bytes = pub_pem_str.encode("utf-8")
            elif isinstance(pub_key_file, str) and pub_key_file.strip():
                pub_bytes = Path(pub_key_file).read_bytes()
            elif fallback_pub_pem is not None:
                pub_bytes = fallback_pub_pem
            if pub_bytes is None:
                raise ValueError(
                    f"{signatures_path}: entry '{exc_id}' missing public key; pass --public-key"
                )
            key_id_val = entry.get("key_id")
            sig_map[exc_id] = ApprovalSignature(
                signature=sig_b64,
                public_key_pem=pub_bytes,
                key_id=key_id_val if isinstance(key_id_val, str) else None,
            )
        else:
            raise ValueError(f"{signatures_path}: invalid signature record for '{exc_id}'")

    return sig_map


def _load_previous_report(path: Path | None) -> GateReport | None:
    if path is None:
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    return GateReport.model_validate(raw)


def _write_artifacts(
    *,
    out_dir: Path,
    finding_paths: Sequence[Path],
    findings: Sequence[FindingIR],
    exceptions: Sequence[ExceptionEntry],
    report: GateReport,
    system_name: str,
    previous_report: GateReport | None = None,
    signing_key_path: Path | None = None,
    key_id: str = "waiverctl-ci",
) -> list[Path]:
    """Emit all governance, SARIF, OSCAL 1.1.2, audit, and DSSE artifacts to ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    # 1. Gate report JSON
    gate_path = out_dir / "gate-report.json"
    gate_path.write_text(
        _dump_json(report.model_dump(mode="json")),
        encoding="utf-8",
    )
    written["gate-report.json"] = gate_path

    # 2. Enriched SARIF 2.1.0 outputs for each SARIF input file
    exceptions_by_id = {exc.id: exc for exc in exceptions}
    for src_path in finding_paths:
        raw_payload: Any = json.loads(src_path.read_text(encoding="utf-8"))
        if raw_payload == []:
            continue
        if detect_format(raw_payload) is IngestFormat.SARIF and isinstance(raw_payload, dict):
            enriched = enrich_sarif(raw_payload, findings, report, exceptions_by_id)
            stem = src_path.name
            if stem.endswith(".sarif.json"):
                out_name = stem[: -len(".sarif.json")] + ".waived.sarif.json"
            elif stem.endswith(".sarif"):
                out_name = stem[: -len(".sarif")] + ".waived.sarif"
            else:
                out_name = f"{src_path.stem}.waived.sarif.json"
            sarif_out = out_dir / out_name
            sarif_out.write_text(_dump_json(enriched), encoding="utf-8")
            written[out_name] = sarif_out

    # 3. NIST OSCAL 1.1.2 Assessment Results + POA&M (schema-validated)
    oscal_bundle = build_oscal_bundle(
        report,
        findings,
        exceptions,
        system_name=system_name,
    )
    validate_oscal_bundle(oscal_bundle)

    ar_path = out_dir / "oscal-assessment-results.json"
    ar_path.write_text(_dump_json(oscal_bundle["assessment-results"]), encoding="utf-8")
    written["oscal-assessment-results.json"] = ar_path

    poam_path = out_dir / "oscal-poam.json"
    poam_path.write_text(_dump_json(oscal_bundle["poam"]), encoding="utf-8")
    written["oscal-poam.json"] = poam_path

    # 4. SOC 2 / ISO 27001 / DORA / NIST 800-53 Audit Register (JSON + Markdown)
    audit_json = build_audit_json(
        report,
        findings,
        exceptions,
        previous_report=previous_report,
    )
    audit_json_path = out_dir / "audit-register.json"
    audit_json_path.write_text(_dump_json(audit_json), encoding="utf-8")
    written["audit-register.json"] = audit_json_path

    audit_md = render_audit_markdown(
        report,
        findings,
        exceptions,
        previous_report=previous_report,
    )
    audit_md_path = out_dir / "audit-register.md"
    audit_md_path.write_text(audit_md, encoding="utf-8")
    written["audit-register.md"] = audit_md_path

    # 5. DSSE-style SHA-256 Evidence Envelope (optionally Ed25519-signed)
    private_key_bytes = signing_key_path.read_bytes() if signing_key_path is not None else None
    envelope = create_evidence_envelope(
        written,
        metadata={
            "tool": "waiverctl",
            "version": __version__,
            "system_name": system_name,
            "gate_passed": report.passed,
            "total_findings": report.total_findings,
            "suppressed_findings": report.suppressed_findings,
            "unwaived_findings": len(report.unwaived_findings),
        },
        private_key=private_key_bytes,
        key_id=key_id,
        created_at=report.evaluated_at,
    )
    envelope_path = out_dir / "evidence-envelope.json"
    envelope_path.write_text(_dump_json(envelope), encoding="utf-8")
    written["evidence-envelope.json"] = envelope_path

    return list(written.values())


def _format_gate_text(report: GateReport) -> str:
    badge = "PASS" if report.passed else "FAIL"
    lines: list[str] = [
        f"waiverctl gate: {badge}",
        f"  evaluated_at : {report.evaluated_at.isoformat()}",
        f"  findings     : total={report.total_findings}, "
        f"suppressed={report.suppressed_findings}, "
        f"unwaived={len(report.unwaived_findings)}",
        f"  exceptions   : {len(report.evaluations)}",
    ]
    if report.evaluations:
        lines.append("  evaluations  :")
        for ev in report.evaluations:
            lines.append(
                f"    - {ev.exception_id}: {ev.status.value} "
                f"(matches={ev.match_count}, sod={ev.sod_verified}, sig={ev.signature_verified})"
            )
    if report.policy_violations:
        lines.append("  violations   :")
        for violation in report.policy_violations:
            lines.append(f"    - {violation}")
    if report.warnings:
        lines.append("  warnings     :")
        for warning in report.warnings:
            lines.append(f"    - {warning}")
    return "\n".join(lines) + "\n"


def _resolve_inputs_from_args(
    args: argparse.Namespace,
) -> tuple[list[Path], list[ExceptionEntry], PolicyConfig]:
    if getattr(args, "demo", False):
        finding_paths, exceptions_path, policy_path = _resolve_demo_inputs()
        if getattr(args, "findings", None):
            finding_paths = [Path(p) for p in args.findings]
        if getattr(args, "exceptions", None):
            exceptions_path = Path(args.exceptions)
        if getattr(args, "policy", None):
            policy_path = Path(args.policy)
        return (
            finding_paths,
            load_exceptions(exceptions_path),
            load_policy(policy_path),
        )

    raw_findings: list[str] = getattr(args, "findings", None) or []
    if not raw_findings:
        raise ValueError("At least one --findings path is required (or pass --demo).")
    finding_paths = [Path(p) for p in raw_findings]

    exceptions_arg: str | None = getattr(args, "exceptions", None)
    exceptions = load_exceptions(Path(exceptions_arg)) if exceptions_arg is not None else []

    policy_arg: str | None = getattr(args, "policy", None)
    policy = load_policy(Path(policy_arg)) if policy_arg is not None else PolicyConfig()
    return finding_paths, exceptions, policy


def _cmd_gate(args: argparse.Namespace) -> int:
    finding_paths, exceptions, policy = _resolve_inputs_from_args(args)
    findings = load_findings(finding_paths)
    base_exceptions = (
        load_exceptions(Path(args.base_exceptions))
        if args.base_exceptions is not None
        else None
    )
    signatures = _load_signatures_map(
        Path(args.signatures) if args.signatures is not None else None,
        Path(args.public_key) if args.public_key is not None else None,
    )
    eval_now = _parse_utc_timestamp(args.now)
    previous_report = _load_previous_report(
        Path(args.previous_report) if args.previous_report is not None else None
    )

    report = evaluate_gate(
        findings,
        exceptions,
        policy,
        now=eval_now,
        base_exceptions=base_exceptions,
        pr_author=args.pr_author,
        pr_approvers=args.pr_approver or (),
        signatures=signatures,
    )

    if args.out_dir is not None:
        _write_artifacts(
            out_dir=Path(args.out_dir),
            finding_paths=finding_paths,
            findings=findings,
            exceptions=exceptions,
            report=report,
            system_name=args.system_name,
            previous_report=previous_report,
            signing_key_path=Path(args.signing_key) if args.signing_key is not None else None,
            key_id=args.key_id,
        )

    if args.format == "json":
        sys.stdout.write(_dump_json(report.model_dump(mode="json")))
    elif args.format == "markdown":
        sys.stdout.write(
            render_audit_markdown(
                report,
                findings,
                exceptions,
                previous_report=previous_report,
            )
        )
    else:
        sys.stdout.write(_format_gate_text(report))

    if args.no_fail:
        return 0
    return 0 if report.passed else 1


def _cmd_compile(args: argparse.Namespace) -> int:
    finding_paths, exceptions, policy = _resolve_inputs_from_args(args)
    findings = load_findings(finding_paths)
    base_exceptions = (
        load_exceptions(Path(args.base_exceptions))
        if args.base_exceptions is not None
        else None
    )
    signatures = _load_signatures_map(
        Path(args.signatures) if args.signatures is not None else None,
        Path(args.public_key) if args.public_key is not None else None,
    )
    eval_now = _parse_utc_timestamp(args.now)
    previous_report = _load_previous_report(
        Path(args.previous_report) if args.previous_report is not None else None
    )

    report = evaluate_gate(
        findings,
        exceptions,
        policy,
        now=eval_now,
        base_exceptions=base_exceptions,
        pr_author=args.pr_author,
        pr_approvers=args.pr_approver or (),
        signatures=signatures,
    )

    out_dir = Path(args.out_dir)
    written = _write_artifacts(
        out_dir=out_dir,
        finding_paths=finding_paths,
        findings=findings,
        exceptions=exceptions,
        report=report,
        system_name=args.system_name,
        previous_report=previous_report,
        signing_key_path=Path(args.signing_key) if args.signing_key is not None else None,
        key_id=args.key_id,
    )

    summary = {
        "gate_passed": report.passed,
        "evaluated_at": report.evaluated_at.isoformat(),
        "total_findings": report.total_findings,
        "suppressed_findings": report.suppressed_findings,
        "unwaived_findings": len(report.unwaived_findings),
        "out_dir": str(out_dir),
        "artifacts": [p.name for p in written],
    }
    if args.format == "json":
        sys.stdout.write(_dump_json(summary))
    else:
        badge = "PASS" if report.passed else "FAIL"
        sys.stdout.write(
            f"waiverctl compile: {badge} -> {out_dir} ({len(written)} artifacts)\n"
        )
        for path in written:
            sys.stdout.write(f"  - {path.name}\n")

    if args.fail_on_gate and not report.passed:
        return 1
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    if args.keygen:
        if args.private_key is None or args.public_key is None:
            raise ValueError("--keygen requires both --private-key and --public-key paths.")
        priv_pem, pub_pem = generate_ed25519_keypair()
        priv_path = Path(args.private_key)
        pub_path = Path(args.public_key)
        priv_path.parent.mkdir(parents=True, exist_ok=True)
        pub_path.parent.mkdir(parents=True, exist_ok=True)
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(pub_pem)
        sys.stdout.write(f"Generated Ed25519 keypair: {priv_path} and {pub_path}\n")
        return 0

    if args.exceptions is None:
        raise ValueError("--exceptions is required for signing or verification.")
    exceptions = load_exceptions(Path(args.exceptions))

    if args.verify:
        if args.signatures is None:
            raise ValueError("--verify requires --signatures.")
        sig_map = _load_signatures_map(
            Path(args.signatures),
            Path(args.public_key) if args.public_key is not None else None,
        )
        assert sig_map is not None
        targets = (
            [e for e in exceptions if e.id == args.id]
            if args.id is not None
            else list(exceptions)
        )
        if not targets:
            raise ValueError(f"No matching exception found for id={args.id!r}")

        results: dict[str, bool] = {}
        all_ok = True
        for entry in targets:
            sig_item = sig_map.get(entry.id)
            if sig_item is None:
                results[entry.id] = False
                all_ok = False
                continue
            if isinstance(sig_item, ApprovalSignature):
                ok = verify_exception_signature(entry, sig_item.signature, sig_item.public_key_pem)
            else:
                ok = verify_exception_signature(entry, sig_item[0], sig_item[1])
            results[entry.id] = ok
            if not ok:
                all_ok = False

        sys.stdout.write(_dump_json({"verified": all_ok, "results": results}))
        return 0 if all_ok else 1

    if args.private_key is None:
        raise ValueError("--private-key is required to sign exceptions.")

    priv_key = load_private_key(Path(args.private_key).read_bytes())
    pub_pem_str = (
        priv_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    if args.id is not None:
        targets = [e for e in exceptions if e.id == args.id]
        if not targets:
            raise ValueError(f"Exception id '{args.id}' not found in {args.exceptions}")
    else:
        targets = [e for e in exceptions if e.approver and e.approver.strip()]
        if not targets:
            raise ValueError("No exceptions with a non-empty approver found to sign.")

    output: dict[str, dict[str, Any]] = {}
    for entry in targets:
        output[entry.id] = {
            "approver": entry.approver,
            "digest": exception_digest(entry),
            "key_id": args.key_id,
            "public_key_pem": pub_pem_str,
            "signature": sign_exception(entry, priv_key),
        }

    rendered = _dump_json(output)
    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        sys.stdout.write(f"Signed {len(output)} exception(s) -> {out_path}\n")
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base_entries = load_exceptions(Path(args.base))
    head_entries = load_exceptions(Path(args.head))
    mutations = diff_exceptions(base_entries, head_entries)
    risk_increasing = [m for m in mutations if m.is_risk_increasing]

    if args.format == "json":
        payload = {
            "total_mutations": len(mutations),
            "risk_increasing_count": len(risk_increasing),
            "requires_sod_review": len(risk_increasing) > 0,
            "mutations": [
                {
                    **m.model_dump(mode="json"),
                    "is_risk_increasing": m.is_risk_increasing,
                }
                for m in mutations
            ],
        }
        sys.stdout.write(_dump_json(payload))
    else:
        if not mutations:
            sys.stdout.write("No semantic exception mutations detected.\n")
        else:
            sys.stdout.write(
                f"Detected {len(mutations)} mutation(s) "
                f"({len(risk_increasing)} risk-increasing):\n"
            )
            for m in mutations:
                tag = "[RISK+]" if m.is_risk_increasing else "[SAFE ]"
                sys.stdout.write(
                    f"  {tag} {m.exception_id} ({m.kind.value}): {m.summary}\n"
                )

    if args.fail_on_risk_increase and risk_increasing:
        return 1
    return 0


def _cmd_crosswalk(args: argparse.Namespace) -> int:
    rows: list[dict[str, Any]] = []

    if args.tool is not None or args.rule is not None:
        if not args.tool or not args.rule:
            raise ValueError("Both --tool and --rule must be provided together.")
        canonical_tool = normalize_tool_name(args.tool)
        controls = list(map_controls(canonical_tool, args.rule))
        rows.append(
            {
                "tool": canonical_tool,
                "rule_id": args.rule,
                "controls": controls,
            }
        )
    else:
        if args.demo:
            finding_paths, _, _ = _resolve_demo_inputs()
        elif args.findings:
            finding_paths = [Path(p) for p in args.findings]
        else:
            raise ValueError("Provide --tool/--rule, --findings, or --demo.")

        findings = load_findings(finding_paths)
        seen_pairs: set[tuple[str, str]] = set()
        for finding in findings:
            pair = (finding.tool, finding.rule_id)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            rows.append(
                {
                    "tool": finding.tool,
                    "rule_id": finding.rule_id,
                    "controls": list(finding.controls),
                }
            )
        rows.sort(key=lambda r: (str(r["tool"]), str(r["rule_id"])))

    if args.format == "json":
        sys.stdout.write(_dump_json({"mappings": rows}))
    else:
        for row in rows:
            ctrls = ", ".join(row["controls"]) if row["controls"] else "(unmapped)"
            sys.stdout.write(f"{row['tool']}:{row['rule_id']} -> {ctrls}\n")
    return 0


def _add_common_eval_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--findings",
        nargs="+",
        action="extend",
        help="Scanner finding report path(s) (SARIF 2.1.0, Prowler OCSF, or Cloud Custodian JSON).",
    )
    parser.add_argument(
        "-e",
        "--exceptions",
        help="Path to declarative exceptions YAML/JSON manifest.",
    )
    parser.add_argument(
        "-p",
        "--policy",
        help="Path to governance policy YAML/JSON file.",
    )
    parser.add_argument(
        "--base-exceptions",
        help="Optional baseline exceptions file for semantic diff and SoD enforcement.",
    )
    parser.add_argument("--pr-author", help="Pull request author identity for SoD verification.")
    parser.add_argument(
        "--pr-approver",
        action="append",
        help="Pull request approver identity (repeatable).",
    )
    parser.add_argument(
        "--signatures",
        help="Path to JSON file containing detached Ed25519 exception signatures.",
    )
    parser.add_argument(
        "--public-key",
        help="Fallback Ed25519 public key PEM file for verifying signatures.",
    )
    parser.add_argument(
        "--now",
        help="Override evaluation timestamp in UTC ISO-8601 (e.g. 2026-12-15T00:00:00Z).",
    )
    parser.add_argument(
        "--previous-report",
        help="Path to prior gate-report.json for Type II continuity window diff.",
    )
    parser.add_argument(
        "--system-name",
        default="waiverctl-target",
        help="System name embedded in OSCAL 1.1.2 metadata (default: waiverctl-target).",
    )
    parser.add_argument(
        "--signing-key",
        help="Optional Ed25519 private key PEM to sign the DSSE evidence envelope.",
    )
    parser.add_argument(
        "--key-id",
        default="waiverctl-ci",
        help="Key identifier recorded in DSSE evidence envelope signatures.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run against bundled examples/ scanner reports, exceptions.yml, and policy.yml.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ``waiverctl`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="waiverctl",
        description=(
            "Git-native, SoD-verified Exception-as-Code and risk-acceptance gate "
            "for SARIF 2.1.0, NIST OSCAL 1.1.2, and SOC 2 / ISO 27001 / DORA."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a live end-to-end demo compile against bundled examples/ fixtures.",
    )
    parser.add_argument(
        "--out-dir",
        default="waiverctl-demo-artifacts",
        help="Output directory when invoking top-level --demo (default: waiverctl-demo-artifacts).",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # gate
    gate_parser = subparsers.add_parser(
        "gate",
        help="Evaluate findings against waivers and policy (fail-closed).",
    )
    _add_common_eval_args(gate_parser)
    gate_parser.add_argument(
        "--out-dir",
        help="Optional directory to emit SARIF, OSCAL 1.1.2, audit, and DSSE artifacts.",
    )
    gate_parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Stdout summary format (default: text).",
    )
    gate_parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Always exit 0 even when the policy gate fails (audit/report-only mode).",
    )
    gate_parser.set_defaults(handler=_cmd_gate)

    # compile
    compile_parser = subparsers.add_parser(
        "compile",
        help="Compile SARIF 2.1.0, OSCAL 1.1.2 AR+POA&M, audit registers, and DSSE envelope.",
    )
    _add_common_eval_args(compile_parser)
    compile_parser.add_argument(
        "--out-dir",
        default="waiverctl-artifacts",
        help="Output directory for compiled artifacts (default: waiverctl-artifacts).",
    )
    compile_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout summary format (default: text).",
    )
    compile_parser.add_argument(
        "--fail-on-gate",
        action="store_true",
        help="Exit 1 if the evaluated policy gate does not pass.",
    )
    compile_parser.set_defaults(handler=_cmd_compile)

    # sign
    sign_parser = subparsers.add_parser(
        "sign",
        help="Generate Ed25519 keys, sign exception approvals, or verify detached signatures.",
    )
    sign_parser.add_argument(
        "--keygen",
        action="store_true",
        help="Generate a new Ed25519 keypair at --private-key and --public-key.",
    )
    sign_parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify --signatures against --exceptions and public keys.",
    )
    sign_parser.add_argument("-e", "--exceptions", help="Path to exceptions YAML/JSON file.")
    sign_parser.add_argument("--id", help="Specific exception ID to sign or verify.")
    sign_parser.add_argument("--private-key", help="Path to Ed25519 private key PEM.")
    sign_parser.add_argument("--public-key", help="Path to Ed25519 public key PEM.")
    sign_parser.add_argument("--signatures", help="Path to JSON signatures file (for --verify).")
    sign_parser.add_argument("--out", help="Output path for signed JSON map (defaults to stdout).")
    sign_parser.add_argument(
        "--key-id",
        default="default",
        help="Key identifier embedded in signature metadata (default: default).",
    )
    sign_parser.set_defaults(handler=_cmd_sign)

    # diff
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compute semantic risk-delta diff between base and head exception manifests.",
    )
    diff_parser.add_argument("--base", required=True, help="Baseline exceptions YAML/JSON file.")
    diff_parser.add_argument("--head", required=True, help="Updated exceptions YAML/JSON file.")
    diff_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    diff_parser.add_argument(
        "--fail-on-risk-increase",
        action="store_true",
        help="Exit 1 if any risk-increasing mutation is detected.",
    )
    diff_parser.set_defaults(handler=_cmd_diff)

    # crosswalk
    cw_parser = subparsers.add_parser(
        "crosswalk",
        help="Map scanner rules or findings to SOC 2 / ISO 27001 / NIST 800-53 / DORA controls.",
    )
    cw_parser.add_argument("--tool", help="Scanner tool name (e.g. checkov, trivy, prowler).")
    cw_parser.add_argument("--rule", help="Scanner rule ID (e.g. CKV_AWS_18, CVE-2024-45337).")
    cw_parser.add_argument(
        "-f",
        "--findings",
        nargs="+",
        action="extend",
        help="Scanner report path(s) to extract and map rules from.",
    )
    cw_parser.add_argument(
        "--demo",
        action="store_true",
        help="Inspect compliance crosswalks for bundled examples/ scanner fixtures.",
    )
    cw_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    cw_parser.set_defaults(handler=_cmd_crosswalk)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        if args.demo:
            demo_args = parser.parse_args(["compile", "--demo", "--out-dir", args.out_dir])
            return _run_handler(demo_args)
        parser.print_help(sys.stderr)
        return 2

    return _run_handler(args)


def _run_handler(args: argparse.Namespace) -> int:
    try:
        handler = args.handler
        return int(handler(args))
    except (ValueError, FileNotFoundError, IngestError, OSError) as exc:
        sys.stderr.write(f"waiverctl error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
