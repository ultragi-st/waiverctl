"""Adversarial red-team tests for waiverctl.crypto (Ed25519, canonical JSON, DSSE)."""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from waiverctl.crypto import (
    DSSE_PAYLOAD_TYPE,
    canonical_exception_payload,
    canonical_json_bytes,
    compute_sha256_bytes,
    create_evidence_envelope,
    dsse_pae,
    exception_digest,
    generate_ed25519_keypair,
    load_private_key,
    load_public_key,
    sign_exception,
    verify_evidence_envelope,
    verify_exception_signature,
)
from waiverctl.models import ExceptionEntry, RenewalEntry, Severity

_BASE_CREATED = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_BASE_EXPIRES = datetime(2026, 2, 1, 0, 0, 0, tzinfo=UTC)


def _make_entry(**overrides: Any) -> ExceptionEntry:
    defaults: dict[str, Any] = {
        "id": "EXC-REDTEAM-001",
        "rule_id": "CKV_AWS_20",
        "requester": "dev@example.com",
        "approver": "sec@example.com",
        "created_at": _BASE_CREATED,
        "expires_at": _BASE_EXPIRES,
        "justification": "Legacy bucket pending migration",
        "tool": "checkov",
        "fingerprint": "fp-abc123",
        "file_path": "infra/storage/s3.tf",
        "resource_id": "aws_s3_bucket.legacy",
        "path_glob": "infra/storage/*.tf",
        "max_matches": 1,
        "severity": Severity.HIGH,
        "compensating_control": "WAF + private VPC endpoint",
        "ticket": "SEC-1042",
        "controls": ("SOC2-CC6.1",),
    }
    defaults.update(overrides)
    return ExceptionEntry(**defaults)


def _flip_b64_bit(b64_str: str, byte_index: int = 0, bit_mask: int = 0x01) -> str:
    raw = bytearray(base64.b64decode(b64_str.encode("ascii"), validate=True))
    raw[byte_index] ^= bit_mask
    return base64.b64encode(bytes(raw)).decode("ascii")


# ---------------------------------------------------------------------------
# 1. Tampered Ed25519 payloads & signature byte mutations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("byte_idx", [0, 31, 63])
def test_ed25519_single_bit_flip_in_signature_rejected(byte_idx: int) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry = _make_entry()
    sig = sign_exception(entry, priv_pem)

    tampered_sig = _flip_b64_bit(sig, byte_index=byte_idx)
    assert tampered_sig != sig
    assert verify_exception_signature(entry, tampered_sig, pub_pem) is False


@pytest.mark.parametrize(
    "bad_sig",
    [
        "",
        "   ",
        "!!!not-base64!!!",
        base64.b64encode(b"\x00" * 63).decode("ascii"),  # truncated
        base64.b64encode(b"\x00" * 65).decode("ascii"),  # extended
        "\u00e9" * 64,  # non-ASCII
    ],
)
def test_ed25519_malformed_signatures_fail_closed(bad_sig: str) -> None:
    _, pub_pem = generate_ed25519_keypair()
    entry = _make_entry()
    assert verify_exception_signature(entry, bad_sig, pub_pem) is False


def test_ed25519_base64_whitespace_smuggling_rejected() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry = _make_entry()
    sig = sign_exception(entry, priv_pem)
    # validate=True must reject embedded newlines/spaces in base64 signature
    assert verify_exception_signature(entry, f"{sig[:16]}\n{sig[16:]}", pub_pem) is False
    assert verify_exception_signature(entry, f" {sig} ", pub_pem) is False


@pytest.mark.parametrize(
    ("field", "mutated_value"),
    [
        ("id", "EXC-REDTEAM-002"),
        ("rule_id", "CKV_AWS_21"),
        ("approver", "attacker@example.com"),
        ("approver", " sec@example.com "),
        ("expires_at", _BASE_EXPIRES + timedelta(seconds=1)),
        ("tool", "trivy"),
        ("fingerprint", "fp-forged"),
        ("file_path", "infra/storage/other.tf"),
        ("resource_id", "aws_s3_bucket.prod"),
        ("path_glob", "infra/**/*.tf"),
        ("max_matches", 2),
        ("severity", Severity.CRITICAL),
    ],
)
def test_ed25519_bound_field_tampering_invalidates_signature(
    field: str,
    mutated_value: Any,
) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry = _make_entry()
    sig = sign_exception(entry, priv_pem)

    tampered = entry.model_copy(update={field: mutated_value})
    assert verify_exception_signature(tampered, sig, pub_pem) is False


def test_ed25519_renewal_extending_ttl_invalidates_original_signature() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry = _make_entry()
    sig = sign_exception(entry, priv_pem)

    renewal = RenewalEntry(
        renewed_at=_BASE_EXPIRES - timedelta(days=1),
        previous_expires_at=_BASE_EXPIRES,
        new_expires_at=_BASE_EXPIRES + timedelta(days=14),
        requester="dev@example.com",
        approver="sec@example.com",
        reason="Extension",
    )
    renewed_entry = entry.model_copy(update={"renewals": (renewal,)})
    assert verify_exception_signature(renewed_entry, sig, pub_pem) is False


def test_ed25519_cross_exception_signature_replay_rejected() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry_a = _make_entry(id="EXC-A")
    entry_b = _make_entry(id="EXC-B")
    sig_a = sign_exception(entry_a, priv_pem)
    assert verify_exception_signature(entry_b, sig_a, pub_pem) is False


@pytest.mark.parametrize("bad_approver", [None, "", "   \t\n"])
def test_ed25519_missing_or_blank_approver_rejected(bad_approver: str | None) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    valid_entry = _make_entry()
    sig = sign_exception(valid_entry, priv_pem)

    bad_entry = valid_entry.model_copy(update={"approver": bad_approver})
    with pytest.raises(ValueError, match="approver"):
        sign_exception(bad_entry, priv_pem)
    assert verify_exception_signature(bad_entry, sig, pub_pem) is False


# ---------------------------------------------------------------------------
# 2. Wrong key & key-type confusion attacks
# ---------------------------------------------------------------------------


def test_wrong_ed25519_key_rejected_for_exception_and_dsse() -> None:
    priv_a, _pub_a = generate_ed25519_keypair()
    _priv_b, pub_b = generate_ed25519_keypair()

    entry = _make_entry()
    sig = sign_exception(entry, priv_a)
    assert verify_exception_signature(entry, sig, pub_b) is False

    env = create_evidence_envelope(
        {"report.sarif": b"{}"},
        private_key=priv_a,
        created_at=_BASE_CREATED,
    )
    assert verify_evidence_envelope(env, pub_b) is False


def test_non_ed25519_keys_rejected() -> None:
    priv_ed, _pub_ed = generate_ed25519_keypair()
    entry = _make_entry()
    sig = sign_exception(entry, priv_ed)
    env = create_evidence_envelope(
        {"report.sarif": b"{}"},
        private_key=priv_ed,
        created_at=_BASE_CREATED,
    )

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_pem = rsa_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    rsa_pub_pem = rsa_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub_pem = ec_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with pytest.raises(ValueError, match="Ed25519"):
        load_private_key(rsa_priv_pem)
    with pytest.raises(ValueError, match="Ed25519"):
        load_public_key(rsa_pub_pem)
    with pytest.raises(ValueError, match="Ed25519"):
        load_public_key(ec_pub_pem)

    for bad_pub in (rsa_pub_pem, ec_pub_pem, priv_ed, b"not-a-pem-key"):
        assert verify_exception_signature(entry, sig, bad_pub) is False
        assert verify_evidence_envelope(env, bad_pub) is False


# ---------------------------------------------------------------------------
# 3. Canonical JSON key-order & serialization tampering
# ---------------------------------------------------------------------------


def test_canonical_json_key_order_invariance_and_type_distinctness() -> None:
    obj1 = {"z": 1, "a": {"d": [3, 2, 1], "b": "caf\u00e9"}}
    obj2 = {"a": {"b": "caf\u00e9", "d": [3, 2, 1]}, "z": 1}
    assert canonical_json_bytes(obj1) == canonical_json_bytes(obj2)
    assert b"\\u00e9" in canonical_json_bytes(obj1)  # ensure_ascii=True

    # Distinct JSON types must not collide
    assert canonical_json_bytes({"v": 1}) != canonical_json_bytes({"v": True})
    assert canonical_json_bytes({"v": 1}) != canonical_json_bytes({"v": 1.0})


def test_canonical_exception_payload_path_and_timezone_normalization() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry_unix = _make_entry(
        file_path="infra/storage/s3.tf",
        path_glob="infra/storage/*.tf",
        expires_at=_BASE_EXPIRES,
    )
    plus_two = timezone(timedelta(hours=2))
    entry_win_tz = _make_entry(
        file_path="infra\\storage\\s3.tf",
        path_glob="infra\\storage\\*.tf",
        expires_at=_BASE_EXPIRES.astimezone(plus_two),
    )

    assert canonical_exception_payload(entry_unix) == canonical_exception_payload(entry_win_tz)
    assert exception_digest(entry_unix) == exception_digest(entry_win_tz)
    sig = sign_exception(entry_unix, priv_pem)
    assert verify_exception_signature(entry_win_tz, sig, pub_pem) is True


def test_dsse_canonical_json_key_order_tampering_rejected() -> None:
    """Re-serializing DSSE payload JSON with altered key order or whitespace must fail."""
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"a.json": b'{"ok":true}', "b.json": b"data"},
        metadata={"run_id": "42", "branch": "main"},
        private_key=priv_pem,
        created_at=_BASE_CREATED,
    )
    assert verify_evidence_envelope(env, pub_pem) is True

    orig_bytes = base64.b64decode(env["payload"].encode("ascii"), validate=True)
    decoded = json.loads(orig_bytes.decode("utf-8"))

    # Reverse top-level key order (semantically identical JSON, non-canonical bytes)
    reversed_dict = {k: decoded[k] for k in reversed(list(decoded.keys()))}
    reordered_bytes = json.dumps(reversed_dict, sort_keys=False, separators=(",", ":")).encode(
        "utf-8"
    )
    assert reordered_bytes != orig_bytes

    # Case A: Reordered payload without updating payloadSha256
    tampered_no_digest = copy.deepcopy(env)
    tampered_no_digest["payload"] = base64.b64encode(reordered_bytes).decode("ascii")
    assert verify_evidence_envelope(tampered_no_digest, pub_pem) is False

    # Case B: Reordered payload WITH attacker-recomputed payloadSha256
    tampered_with_digest = copy.deepcopy(tampered_no_digest)
    tampered_with_digest["payloadSha256"] = compute_sha256_bytes(reordered_bytes)
    assert verify_evidence_envelope(tampered_with_digest, pub_pem) is False

    # Case C: Pretty-printed whitespace injection with recomputed payloadSha256
    pretty_bytes = json.dumps(decoded, sort_keys=True, indent=2).encode("utf-8")
    tampered_ws = copy.deepcopy(env)
    tampered_ws["payload"] = base64.b64encode(pretty_bytes).decode("ascii")
    tampered_ws["payloadSha256"] = compute_sha256_bytes(pretty_bytes)
    assert verify_evidence_envelope(tampered_ws, pub_pem) is False


# ---------------------------------------------------------------------------
# 4. DSSE digest mismatch, PAE framing, and envelope tampering
# ---------------------------------------------------------------------------


def test_dsse_pae_framing_resists_boundary_ambiguity() -> None:
    assert dsse_pae("a b", b"c") != dsse_pae("a", b"b c")
    # UTF-8 byte length (not char count) must be encoded in DSSEv1 PAE
    pt = "application/vnd.test+\u00e9"
    pt_bytes = pt.encode("utf-8")
    pae = dsse_pae(pt, b"hi")
    assert pae == f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + b" 2 hi"


def test_dsse_digest_mismatch_variants_rejected() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b'{"status":"pass"}'},
        private_key=priv_pem,
        created_at=_BASE_CREATED,
    )
    valid_hex: str = env["payloadSha256"]
    flipped_hex = ("0" if valid_hex[0] != "0" else "1") + valid_hex[1:]

    for bad_digest in (
        flipped_hex,
        valid_hex.upper(),  # uppercase hex must not match lowercase sha256 hexdigest
        valid_hex[:-2],
        "",
        "0" * 64,
        12345,
        None,
    ):
        tampered = copy.deepcopy(env)
        tampered["payloadSha256"] = bad_digest
        assert verify_evidence_envelope(tampered, pub_pem) is False


def test_dsse_payload_bit_flip_rejected_even_with_recomputed_sha256() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b'{"status":"pass"}'},
        private_key=priv_pem,
        created_at=_BASE_CREATED,
    )
    raw = bytearray(base64.b64decode(env["payload"].encode("ascii"), validate=True))
    raw[-1] ^= 0x01
    tampered_bytes = bytes(raw)

    tampered = copy.deepcopy(env)
    tampered["payload"] = base64.b64encode(tampered_bytes).decode("ascii")
    tampered["payloadSha256"] = compute_sha256_bytes(tampered_bytes)
    assert verify_evidence_envelope(tampered, pub_pem) is False


def test_dsse_payload_type_substitution_rejected() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b"{}"},
        private_key=priv_pem,
        created_at=_BASE_CREATED,
    )
    for fake_type in ("application/json", "", DSSE_PAYLOAD_TYPE + " "):
        tampered = copy.deepcopy(env)
        tampered["payloadType"] = fake_type
        assert verify_evidence_envelope(tampered, pub_pem) is False


def test_dsse_raw_payload_signature_without_pae_rejected() -> None:
    """A signature over raw payload bytes (omitting DSSEv1 PAE) must be rejected."""
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b"{}"},
        private_key=None,
        created_at=_BASE_CREATED,
    )
    payload_bytes = base64.b64decode(env["payload"].encode("ascii"), validate=True)
    raw_sig = load_private_key(priv_pem).sign(payload_bytes)
    env["signatures"] = [{"keyid": "default", "sig": base64.b64encode(raw_sig).decode("ascii")}]
    assert verify_evidence_envelope(env, pub_pem) is False


def test_dsse_signature_list_and_structure_tampering_fail_closed() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b"{}"},
        private_key=priv_pem,
        key_id="k1",
        created_at=_BASE_CREATED,
    )

    # Empty signatures
    no_sigs = copy.deepcopy(env)
    no_sigs["signatures"] = []
    assert verify_evidence_envelope(no_sigs, pub_pem) is False

    # Single bit-flip in DSSE signature
    flipped_sig = copy.deepcopy(env)
    flipped_sig["signatures"][0]["sig"] = _flip_b64_bit(env["signatures"][0]["sig"], 10)
    assert verify_evidence_envelope(flipped_sig, pub_pem) is False

    # Wrong key_id filter
    assert verify_evidence_envelope(env, pub_pem, key_id="k2") is False

    # Malformed envelope structures must return False without raising
    malformed_cases: list[dict[str, Any]] = [
        {},
        {"payloadType": DSSE_PAYLOAD_TYPE, "payload": env["payload"], "signatures": []},
        {**env, "payload": "not valid b64!!!"},
        {**env, "payload": 123},
        {**env, "payloadType": None},
        {**env, "signatures": "not-a-list"},
        {**env, "signatures": ["not-a-mapping", {"keyid": "k1", "sig": 123}]},
    ]
    for case in malformed_cases:
        assert verify_evidence_envelope(case, pub_pem) is False


# ---------------------------------------------------------------------------
# 5. Red-team findings (documented gaps in current crypto.py implementation)
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason=(
        "FINDING-1: canonical_exception_payload omits requester, compensating_control, "
        "ticket, justification, and controls; mutating them preserves a valid Ed25519 signature."
    ),
)
def test_redteam_finding_unbound_requester_in_exception_signature() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    entry = _make_entry(requester="alice@example.com", approver="bob@example.com")
    sig = sign_exception(entry, priv_pem)

    # Attacker alters requester and compensating_control without re-signing
    tampered = entry.model_copy(
        update={
            "requester": "eve@example.com",
            "compensating_control": "",
            "ticket": "FORGED-999",
        }
    )
    assert verify_exception_signature(tampered, sig, pub_pem) is False


@pytest.mark.xfail(
    strict=True,
    reason=(
        "FINDING-2: verify_evidence_envelope decodes sig base64 outside the per-entry "
        "try/except; a malformed earlier signature entry aborts verification of a valid "
        "subsequent signature when key_id=None."
    ),
)
def test_redteam_finding_multisig_malformed_entry_aborts_valid_cosig() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    env = create_evidence_envelope(
        {"audit.json": b"{}"},
        private_key=priv_pem,
        key_id="good-key",
        created_at=_BASE_CREATED,
    )
    valid_entry = env["signatures"][0]
    env["signatures"] = [
        {"keyid": "attacker-junk", "sig": "!!!malformed-base64!!!"},
        valid_entry,
    ]
    assert verify_evidence_envelope(env, pub_pem) is True


@pytest.mark.xfail(
    strict=True,
    reason=(
        "FINDING-3: verify_evidence_envelope does not enforce expected payloadType "
        "(e.g. DSSE_PAYLOAD_TYPE); any payloadType signed by the same key is accepted."
    ),
)
def test_redteam_finding_dsse_unpinned_payload_type_accepted() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair()
    foreign_env = create_evidence_envelope(
        {"other.bin": b"foreign"},
        private_key=priv_pem,
        payload_type="application/vnd.in-toto+json",
        created_at=_BASE_CREATED,
    )
    assert verify_evidence_envelope(foreign_env, pub_pem) is False
