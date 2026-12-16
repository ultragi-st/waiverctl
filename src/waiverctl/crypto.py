"""Cryptographic digests, Ed25519 approval signatures, and DSSE evidence envelopes."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from waiverctl.models import ExceptionEntry

DSSE_PAYLOAD_TYPE = "application/vnd.waiverctl.evidence+json"


@dataclass(frozen=True, slots=True)
class ApprovalSignature:
    """Detached Ed25519 approval signature bound to an exception entry."""

    signature: str
    public_key_pem: bytes
    key_id: str | None = None


def _normalize_optional_path(value: str | None) -> str | None:
    if value is None:
        return None
    return value.replace("\\", "/")


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize data to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def canonical_exception_payload(entry: ExceptionEntry) -> bytes:
    """Return canonical bytes binding exception metadata, scope, expires_at, and approver."""
    payload: dict[str, Any] = {
        "approver": entry.approver,
        "compensating_control": entry.compensating_control,
        "controls": list(entry.controls),
        "exception_id": entry.id,
        "expires_at": _format_utc(entry.effective_expires_at),
        "justification": entry.justification,
        "requester": entry.requester,
        "rule_id": entry.rule_id,
        "scope": {
            "file_path": _normalize_optional_path(entry.file_path),
            "fingerprint": entry.fingerprint,
            "max_matches": entry.max_matches,
            "path_glob": _normalize_optional_path(entry.path_glob),
            "resource_id": entry.resource_id,
            "severity": entry.severity.value if entry.severity is not None else None,
            "tool": entry.tool,
        },
        "ticket": entry.ticket,
    }
    return canonical_json_bytes(payload)


def exception_digest(entry: ExceptionEntry) -> str:
    """Compute canonical SHA-256 hex digest of an ExceptionEntry."""
    return hashlib.sha256(canonical_exception_payload(entry)).hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest for a file streamed in fixed-size chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 keypair serialized as (private_pem, public_pem)."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_private_key(key: bytes | Ed25519PrivateKey) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM bytes or pass through an existing instance."""
    if isinstance(key, Ed25519PrivateKey):
        return key
    loaded = serialization.load_pem_private_key(key, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    return loaded


def load_public_key(key: bytes | Ed25519PublicKey) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM bytes or pass through an existing instance."""
    if isinstance(key, Ed25519PublicKey):
        return key
    loaded = serialization.load_pem_public_key(key)
    if not isinstance(loaded, Ed25519PublicKey):
        raise ValueError("expected an Ed25519 public key")
    return loaded


def sign_exception(
    entry: ExceptionEntry,
    private_key: bytes | Ed25519PrivateKey,
) -> str:
    """Create a base64-encoded Ed25519 detached approval signature for an exception."""
    if entry.approver is None or not entry.approver.strip():
        raise ValueError("cannot sign an exception without a non-empty approver")
    signer = load_private_key(private_key)
    raw_sig = signer.sign(canonical_exception_payload(entry))
    return base64.b64encode(raw_sig).decode("ascii")


def verify_exception_signature(
    entry: ExceptionEntry,
    signature_b64: str,
    public_key: bytes | Ed25519PublicKey,
) -> bool:
    """Verify a detached Ed25519 approval signature for an exception (fail-closed)."""
    if entry.approver is None or not entry.approver.strip():
        return False
    try:
        raw_sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        verifier = load_public_key(public_key)
        verifier.verify(raw_sig, canonical_exception_payload(entry))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSEv1 Pre-Authentication Encoding (PAE) bytes."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def create_evidence_envelope(
    artifacts: Mapping[str, bytes | Path],
    *,
    metadata: Mapping[str, Any] | None = None,
    private_key: bytes | Ed25519PrivateKey | None = None,
    key_id: str = "default",
    payload_type: str = DSSE_PAYLOAD_TYPE,
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a DSSE-style SHA-256 evidence manifest envelope, optionally Ed25519-signed."""
    timestamp = datetime.now(UTC) if created_at is None else created_at
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("created_at must be timezone-aware (UTC required)")

    artifact_digests: dict[str, dict[str, Any]] = {}
    for name in sorted(artifacts):
        item = artifacts[name]
        if isinstance(item, Path):
            artifact_digests[name] = {
                "sha256": compute_sha256_file(item),
                "size": item.stat().st_size,
            }
        else:
            artifact_digests[name] = {
                "sha256": compute_sha256_bytes(item),
                "size": len(item),
            }

    manifest: dict[str, Any] = {
        "artifacts": artifact_digests,
        "created_at": _format_utc(timestamp),
        "metadata": dict(metadata) if metadata is not None else {},
        "schema_version": "1.0",
    }
    payload_bytes = canonical_json_bytes(manifest)
    payload_b64 = base64.b64encode(payload_bytes).decode("ascii")

    signatures: list[dict[str, str]] = []
    if private_key is not None:
        signer = load_private_key(private_key)
        pae = dsse_pae(payload_type, payload_bytes)
        sig_b64 = base64.b64encode(signer.sign(pae)).decode("ascii")
        signatures.append({"keyid": key_id, "sig": sig_b64})

    return {
        "payloadType": payload_type,
        "payload": payload_b64,
        "payloadSha256": compute_sha256_bytes(payload_bytes),
        "signatures": signatures,
    }


def verify_evidence_envelope(
    envelope: Mapping[str, Any],
    public_key: bytes | Ed25519PublicKey,
    *,
    key_id: str | None = None,
    expected_payload_type: str = DSSE_PAYLOAD_TYPE,
) -> bool:
    """Verify integrity (payloadSha256), pinned payloadType, and Ed25519 DSSE signature."""
    try:
        payload_type = envelope["payloadType"]
        payload_b64 = envelope["payload"]
        expected_sha256 = envelope["payloadSha256"]
        signatures = envelope["signatures"]
        if not isinstance(payload_type, str) or payload_type != expected_payload_type:
            return False
        if not isinstance(payload_b64, str):
            return False
        if not isinstance(expected_sha256, str) or not isinstance(signatures, list):
            return False
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
        if compute_sha256_bytes(payload_bytes) != expected_sha256:
            return False

        verifier = load_public_key(public_key)
        pae = dsse_pae(payload_type, payload_bytes)
        for sig_entry in signatures:
            if not isinstance(sig_entry, Mapping):
                continue
            entry_kid = sig_entry.get("keyid")
            entry_sig = sig_entry.get("sig")
            if key_id is not None and entry_kid != key_id:
                continue
            if not isinstance(entry_sig, str):
                continue
            try:
                raw_sig = base64.b64decode(entry_sig.encode("ascii"), validate=True)
                verifier.verify(raw_sig, pae)
                return True
            except (InvalidSignature, ValueError, TypeError):
                continue
        return False
    except (KeyError, ValueError, TypeError):
        return False


__all__ = [
    "DSSE_PAYLOAD_TYPE",
    "ApprovalSignature",
    "canonical_exception_payload",
    "canonical_json_bytes",
    "compute_sha256_bytes",
    "compute_sha256_file",
    "create_evidence_envelope",
    "dsse_pae",
    "exception_digest",
    "generate_ed25519_keypair",
    "load_private_key",
    "load_public_key",
    "sign_exception",
    "verify_evidence_envelope",
    "verify_exception_signature",
]
