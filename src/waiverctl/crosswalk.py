"""Deterministic scanner-rule to compliance-control crosswalk.

Maps findings from Checkov, Trivy, Semgrep, cfn-lint, Prowler, and Cloud Custodian
to canonical control identifiers across:
- SOC 2 Trust Services Criteria (``SOC2-*``)
- ISO/IEC 27001:2022 Annex A (``ISO27001-*``)
- NIST SP 800-53 Rev. 5 (``NIST-*``)
- EU DORA Regulation 2022/2554 (``DORA-*``)
"""

from __future__ import annotations

import re

# Reusable control bundles by security domain.
_ENCRYPTION_AT_REST: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.24",
    "NIST-SC-28",
    "SOC2-CC6.1",
    "SOC2-CC6.7",
)
_ENCRYPTION_IN_TRANSIT: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.24",
    "NIST-SC-8",
    "SOC2-CC6.1",
    "SOC2-CC6.7",
)
_NETWORK_BOUNDARY: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.20",
    "NIST-SC-7",
    "SOC2-CC6.6",
)
_PUBLIC_ACCESS: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.5.15",
    "NIST-AC-3",
    "NIST-SC-7",
    "SOC2-CC6.1",
    "SOC2-CC6.6",
)
_IAM_LEAST_PRIVILEGE: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.5.15",
    "ISO27001-A.8.2",
    "NIST-AC-6",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
)
_AUTHENTICATION_MFA: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.5",
    "NIST-IA-2",
    "SOC2-CC6.1",
)
_SECRETS_MANAGEMENT: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.5.17",
    "ISO27001-A.8.12",
    "NIST-IA-5",
    "SOC2-CC6.1",
)
_LOGGING_MONITORING: tuple[str, ...] = (
    "DORA-Art.10",
    "ISO27001-A.8.15",
    "NIST-AU-2",
    "NIST-AU-12",
    "SOC2-CC7.2",
)
_BACKUP_RESILIENCE: tuple[str, ...] = (
    "DORA-Art.12",
    "ISO27001-A.8.13",
    "NIST-CP-9",
    "SOC2-A1.2",
)
_VULNERABILITY_MGMT: tuple[str, ...] = (
    "DORA-Art.9",
    "DORA-Art.25",
    "ISO27001-A.8.8",
    "NIST-RA-5",
    "NIST-SI-2",
    "SOC2-CC7.1",
)
_SECURE_CODING: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.28",
    "NIST-SI-10",
    "SOC2-CC8.1",
)
_CONFIG_MANAGEMENT: tuple[str, ...] = (
    "DORA-Art.9",
    "ISO27001-A.8.9",
    "NIST-CM-6",
    "SOC2-CC8.1",
)

_TOOL_ALIASES: dict[str, str] = {
    "checkov": "checkov",
    "bridgecrew": "checkov",
    "trivy": "trivy",
    "aquasec-trivy": "trivy",
    "semgrep": "semgrep",
    "semgrep-oss": "semgrep",
    "cfn-lint": "cfn-lint",
    "cfn_lint": "cfn-lint",
    "cfnlint": "cfn-lint",
    "prowler": "prowler",
    "prowler-ocsf": "prowler",
    "cloud-custodian": "cloud-custodian",
    "cloud_custodian": "cloud-custodian",
    "custodian": "cloud-custodian",
    "c7n": "cloud-custodian",
}

# Exact rule-ID mappings keyed by (canonical_tool, uppercase_rule_id).
_EXACT_TOOL_RULES: dict[tuple[str, str], tuple[str, ...]] = {
    # Checkov (AWS, GCP, Kubernetes, Terraform)
    ("checkov", "CKV_AWS_18"): _LOGGING_MONITORING,
    ("checkov", "CKV_AWS_19"): _ENCRYPTION_AT_REST,
    ("checkov", "CKV_AWS_20"): _PUBLIC_ACCESS,
    ("checkov", "CKV_AWS_21"): _BACKUP_RESILIENCE,
    ("checkov", "CKV_AWS_23"): _CONFIG_MANAGEMENT,
    ("checkov", "CKV_AWS_24"): _NETWORK_BOUNDARY,
    ("checkov", "CKV_AWS_25"): _NETWORK_BOUNDARY,
    ("checkov", "CKV_AWS_53"): _PUBLIC_ACCESS,
    ("checkov", "CKV_AWS_54"): _PUBLIC_ACCESS,
    ("checkov", "CKV_AWS_55"): _PUBLIC_ACCESS,
    ("checkov", "CKV_AWS_56"): _PUBLIC_ACCESS,
    ("checkov", "CKV_AWS_67"): _LOGGING_MONITORING,
    ("checkov", "CKV_AWS_79"): _CONFIG_MANAGEMENT,
    ("checkov", "CKV_AWS_145"): _ENCRYPTION_AT_REST,
    ("checkov", "CKV_AWS_260"): _NETWORK_BOUNDARY,
    ("checkov", "CKV2_AWS_6"): _PUBLIC_ACCESS,
    ("checkov", "CKV2_AWS_61"): _BACKUP_RESILIENCE,
    ("checkov", "CKV2_AWS_62"): _LOGGING_MONITORING,
    ("checkov", "CKV_GCP_28"): _PUBLIC_ACCESS,
    ("checkov", "CKV_GCP_29"): _IAM_LEAST_PRIVILEGE,
    ("checkov", "CKV_GCP_62"): _LOGGING_MONITORING,
    ("checkov", "CKV_GCP_78"): _BACKUP_RESILIENCE,
    ("checkov", "CKV_K8S_20"): _IAM_LEAST_PRIVILEGE,
    ("checkov", "CKV_K8S_22"): _CONFIG_MANAGEMENT,
    ("checkov", "CKV_K8S_23"): _IAM_LEAST_PRIVILEGE,
    # Trivy (IaC AVD & Dockerfile)
    ("trivy", "AVD-AWS-0086"): _PUBLIC_ACCESS,
    ("trivy", "AVD-AWS-0087"): _PUBLIC_ACCESS,
    ("trivy", "AVD-AWS-0088"): _ENCRYPTION_AT_REST,
    ("trivy", "AVD-AWS-0089"): _LOGGING_MONITORING,
    ("trivy", "AVD-AWS-0090"): _BACKUP_RESILIENCE,
    ("trivy", "AVD-AWS-0091"): _PUBLIC_ACCESS,
    ("trivy", "AVD-AWS-0093"): _PUBLIC_ACCESS,
    ("trivy", "AVD-AWS-0094"): _PUBLIC_ACCESS,
    ("trivy", "AVD-AWS-0104"): _NETWORK_BOUNDARY,
    ("trivy", "AVD-AWS-0107"): _NETWORK_BOUNDARY,
    ("trivy", "AVD-AWS-0132"): _ENCRYPTION_AT_REST,
    ("trivy", "AVD-GCP-0001"): _PUBLIC_ACCESS,
    ("trivy", "AVD-GCP-0002"): _IAM_LEAST_PRIVILEGE,
    ("trivy", "AVD-GCP-0066"): _PUBLIC_ACCESS,
    ("trivy", "AVD-DS-0002"): _IAM_LEAST_PRIVILEGE,
    # cfn-lint
    ("cfn-lint", "E1019"): _CONFIG_MANAGEMENT,
    ("cfn-lint", "E3001"): _CONFIG_MANAGEMENT,
    ("cfn-lint", "E3002"): _CONFIG_MANAGEMENT,
    ("cfn-lint", "E3012"): _CONFIG_MANAGEMENT,
    ("cfn-lint", "W2001"): _CONFIG_MANAGEMENT,
    ("cfn-lint", "W3002"): _CONFIG_MANAGEMENT,
    # Prowler
    ("prowler", "S3_BUCKET_PUBLIC_ACCESS"): _PUBLIC_ACCESS,
    ("prowler", "S3_BUCKET_LEVEL_PUBLIC_ACCESS_BLOCK"): _PUBLIC_ACCESS,
    ("prowler", "S3_BUCKET_DEFAULT_ENCRYPTION"): _ENCRYPTION_AT_REST,
    ("prowler", "S3_BUCKET_SERVER_ACCESS_LOGGING_ENABLED"): _LOGGING_MONITORING,
    ("prowler", "S3_BUCKET_VERSIONING_ENABLED"): _BACKUP_RESILIENCE,
    ("prowler", "IAM_ROOT_MFA_ENABLED"): _AUTHENTICATION_MFA,
    ("prowler", "IAM_USER_MFA_ENABLED_CONSOLE_ACCESS"): _AUTHENTICATION_MFA,
    ("prowler", "IAM_NO_ROOT_ACCESS_KEY"): _IAM_LEAST_PRIVILEGE,
    ("prowler", "CLOUDTRAIL_MULTI_REGION_ENABLED"): _LOGGING_MONITORING,
    (
        "prowler",
        "EC2_SECURITYGROUP_ALLOW_INGRESS_FROM_INTERNET_TO_TCP_PORT_22",
    ): _NETWORK_BOUNDARY,
    ("prowler", "STORAGE_BUCKET_UNIFORM_BUCKET_LEVEL_ACCESS"): _IAM_LEAST_PRIVILEGE,
    ("prowler", "STORAGE_BUCKET_PUBLIC_ACCESS_PREVENTION"): _PUBLIC_ACCESS,
    # Cloud Custodian
    ("cloud-custodian", "S3-PUBLIC-BUCKETS"): _PUBLIC_ACCESS,
    ("cloud-custodian", "S3-UNENCRYPTED-BUCKETS"): _ENCRYPTION_AT_REST,
    ("cloud-custodian", "EC2-OPEN-SSH"): _NETWORK_BOUNDARY,
    ("cloud-custodian", "IAM-UNUSED-KEYS"): _IAM_LEAST_PRIVILEGE,
    ("cloud-custodian", "EBS-UNENCRYPTED"): _ENCRYPTION_AT_REST,
    ("cloud-custodian", "RDS-PUBLIC-SNAPSHOTS"): _PUBLIC_ACCESS,
    ("cloud-custodian", "GCP-PUBLIC-BUCKETS"): _PUBLIC_ACCESS,
    ("cloud-custodian", "KMS-KEY-ROTATION"): _ENCRYPTION_AT_REST,
}

# Unambiguous scanner-prefixed exact rules usable when wrapped under generic SARIF/scanner names.
_TOOL_AGNOSTIC_RULE_PREFIXES: tuple[str, ...] = ("CKV_", "CKV2_", "AVD-")
_RULE_ONLY_INDEX: dict[str, tuple[str, ...]] = {
    rule_id: controls
    for (_tool, rule_id), controls in _EXACT_TOOL_RULES.items()
    if rule_id.startswith(_TOOL_AGNOSTIC_RULE_PREFIXES)
}

_WHITESPACE_RUN_RE = re.compile(r"\s+")
_CVE_RULE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.ASCII)
_GHSA_RULE_RE = re.compile(r"^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$", re.ASCII)
_CKV_SECRET_RULE_RE = re.compile(r"^CKV_SECRET_\d+$", re.ASCII)

_KEYWORD_PATTERNS: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (
        re.compile(
            r"\b(?:cve-\d{4}-\d{4,}|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|vuln|outdated|patch)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _VULNERABILITY_MGMT,
    ),
    (
        re.compile(
            r"\b(?:secret|password|passwd|credential|api[_-]?key|private[_-]?key|token)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _SECRETS_MANAGEMENT,
    ),
    (
        re.compile(
            r"\b(?:tls|ssl|https|in[_-]?transit|weak[_-]?cipher)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _ENCRYPTION_IN_TRANSIT,
    ),
    (
        re.compile(
            r"\b(?:encrypt|kms|cmk|at[_-]?rest|md5|sha1|crypto)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _ENCRYPTION_AT_REST,
    ),
    (
        re.compile(
            r"\b(?:public|acl|world[_-]?read|anonymous|unauthenticated|exposed)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _PUBLIC_ACCESS,
    ),
    (
        re.compile(
            r"\b(?:ssh|rdp|ingress|egress|firewall|security[_-]?group|0\.0\.0\.0|port[_-]?22)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _NETWORK_BOUNDARY,
    ),
    (
        re.compile(r"\b(?:mfa|2fa|multi[_-]?factor)\b", re.IGNORECASE | re.ASCII),
        _AUTHENTICATION_MFA,
    ),
    (
        re.compile(
            r"\b(?:iam|root|least[_-]?priv|privileged|non[_-]?root|admin|rbac|uniform[_-]?bucket)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _IAM_LEAST_PRIVILEGE,
    ),
    (
        re.compile(
            r"\b(?:log|logging|audit|cloudtrail|monitor|flow[_-]?log)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _LOGGING_MONITORING,
    ),
    (
        re.compile(
            r"\b(?:backup|versioning|snapshot|retention|recovery|multi[_-]?az)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _BACKUP_RESILIENCE,
    ),
    (
        re.compile(
            r"\b(?:sql[_-]?inject|sqli|xss|command[_-]?inject|deserial|pickle|eval|ssrf|csrf|traversal)\b",
            re.IGNORECASE | re.ASCII,
        ),
        _SECURE_CODING,
    ),
)

_CFN_LINT_RULE_RE = re.compile(r"^[EWI]\d{4}$", re.ASCII)


def normalize_tool_name(tool: str) -> str:
    """Return a canonical lowercase scanner identifier."""
    cleaned = _WHITESPACE_RUN_RE.sub("-", tool.strip().lower())
    return _TOOL_ALIASES.get(cleaned, cleaned)


def map_controls(tool: str, rule_id: str) -> tuple[str, ...]:
    """Map a scanner ``(tool, rule_id)`` pair to deterministic compliance controls.

    Returns a sorted, deduplicated tuple of control identifiers spanning SOC 2,
    ISO 27001:2022, NIST 800-53 Rev. 5, and EU DORA. Returns an empty tuple if
    no mapping applies.
    """
    canonical_tool = normalize_tool_name(tool)
    normalized_rule = rule_id.strip().upper()
    if not normalized_rule:
        return ()

    if (canonical_tool, normalized_rule) in _EXACT_TOOL_RULES:
        return tuple(sorted(set(_EXACT_TOOL_RULES[(canonical_tool, normalized_rule)])))

    if normalized_rule in _RULE_ONLY_INDEX:
        return tuple(sorted(set(_RULE_ONLY_INDEX[normalized_rule])))

    # Strict format-validated mappings for structured rule families.
    if _CVE_RULE_RE.match(normalized_rule) or _GHSA_RULE_RE.match(normalized_rule):
        return tuple(sorted(set(_VULNERABILITY_MGMT)))
    if _CKV_SECRET_RULE_RE.match(normalized_rule):
        return tuple(sorted(set(_SECRETS_MANAGEMENT)))
    if canonical_tool == "cfn-lint" and _CFN_LINT_RULE_RE.match(normalized_rule):
        return tuple(sorted(set(_CONFIG_MANAGEMENT)))

    # Keyword-based fallback matching across tool families.
    matched: set[str] = set()
    for pattern, controls in _KEYWORD_PATTERNS:
        if pattern.search(rule_id):
            matched.update(controls)

    if matched:
        return tuple(sorted(matched))

    if canonical_tool == "semgrep":
        return tuple(sorted(set(_SECURE_CODING)))

    return ()


__all__ = ["map_controls", "normalize_tool_name"]
