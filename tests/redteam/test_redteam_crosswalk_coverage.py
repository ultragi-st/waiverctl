"""Red-team adversarial tests for ``waiverctl.crosswalk``.

Targets:
1. Case sensitivity & whitespace normalization (tools, rules, Unicode digits).
2. Unknown tool/rule fallbacks, prefix-spoofing, cross-tool rule leakage, and
   unanchored keyword-regex false positives.
3. Deterministic, sorted, deduplicated, 4-framework control tuple invariants
   (including Hypothesis fuzzing).

Confirmed defects in ``src/waiverctl/crosswalk.py`` are encoded as
``@pytest.mark.xfail(strict=True)`` so they surface clearly without modifying
production source code.
"""

from __future__ import annotations

import random
import re

import pytest

from waiverctl import crosswalk
from waiverctl.crosswalk import map_controls, normalize_tool_name

_VALID_CONTROL_RE = re.compile(r"^(SOC2|ISO27001|NIST|DORA)-[A-Za-z0-9.-]+$")
_REQUIRED_FRAMEWORKS = ("DORA-", "ISO27001-", "NIST-", "SOC2-")


def _assert_canonical_tuple(controls: tuple[str, ...]) -> None:
    """Assert return value is a strictly sorted, deduplicated tuple of valid controls."""
    assert isinstance(controls, tuple)
    assert all(isinstance(c, str) for c in controls)
    assert list(controls) == sorted(controls), f"Unsorted controls: {controls}"
    assert len(controls) == len(set(controls)), f"Duplicate controls: {controls}"
    for control in controls:
        assert _VALID_CONTROL_RE.match(control), f"Malformed control ID: {control!r}"
    if controls:
        for prefix in _REQUIRED_FRAMEWORKS:
            assert any(c.startswith(prefix) for c in controls), (
                f"Missing framework {prefix}* in {controls}"
            )


class TestCaseSensitivityAndNormalization:
    """Case-insensitivity and whitespace handling for tools and rules."""

    def test_all_exact_rules_case_and_whitespace_invariant(self) -> None:
        for (tool, rule_id), expected_bundle in crosswalk._EXACT_TOOL_RULES.items():
            expected = tuple(sorted(set(expected_bundle)))
            variants = [
                (tool.lower(), rule_id.lower()),
                (tool.upper(), rule_id.upper()),
                (tool.title(), rule_id.swapcase()),
                (f"  {tool.upper()} \t", f"\n  {rule_id.lower()}  \t"),
            ]
            for t_var, r_var in variants:
                got = map_controls(t_var, r_var)
                _assert_canonical_tuple(got)
                assert got == expected, (
                    f"Case/whitespace drift for ({t_var!r}, {r_var!r}): {got} != {expected}"
                )

    def test_all_tool_aliases_case_and_whitespace_invariant(self) -> None:
        for alias, canonical in crosswalk._TOOL_ALIASES.items():
            for variant in (alias.lower(), alias.upper(), f"  {alias.title()} \n"):
                assert normalize_tool_name(variant) == canonical

    @pytest.mark.parametrize(
        ("tool", "rule_id"),
        [
            ("trivy", "cve-2025-12345"),
            ("TRIVY", "CVE-2025-12345"),
            ("trivy", "ghsa-abcd-efgh-ijkl"),
            ("checkov", "ckv_secret_99"),
            ("CHECKOV", "  CkV_SeCrEt_99  "),
            ("cfn-lint", "e9999"),
            ("CFN_LINT", "w0001"),
            ("CfnLint", "i4321"),
        ],
    )
    def test_prefix_and_regex_families_case_insensitive(
        self, tool: str, rule_id: str
    ) -> None:
        lower = map_controls(tool.lower(), rule_id.lower())
        upper = map_controls(tool.upper(), rule_id.upper())
        _assert_canonical_tuple(lower)
        assert lower != ()
        assert lower == upper

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: normalize_tool_name uses .replace(' ', '-') without "
            "collapsing repeated spaces or tabs, so 'cloud  custodian' and "
            "'cloud\\tcustodian' fail to resolve to 'cloud-custodian'."
        ),
    )
    @pytest.mark.parametrize("raw_tool", ["cloud  custodian", "cloud\tcustodian"])
    def test_tool_internal_whitespace_collapsing(self, raw_tool: str) -> None:
        assert normalize_tool_name(raw_tool) == "cloud-custodian"

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: _CFN_LINT_RULE_RE (^[EWI]\\d{4}$) lacks re.ASCII, "
            "so Arabic-Indic digits 'E\\u0661\\u0662\\u0663\\u0664' falsely map to "
            "_CONFIG_MANAGEMENT."
        ),
    )
    def test_cfn_lint_rejects_non_ascii_unicode_digits(self) -> None:
        assert map_controls("cfn-lint", "E\u0661\u0662\u0663\u0664") == ()


class TestUnknownToolAndRuleFallbacks:
    """Adversarial fallback, prefix-spoofing, leakage, and false-positive checks."""

    @pytest.mark.parametrize("tool", ["", "unknown", "semgrep", "checkov", "cfn-lint"])
    @pytest.mark.parametrize("rule_id", ["", " ", "   ", "\t\n\r"])
    def test_empty_or_whitespace_rule_always_returns_empty(
        self, tool: str, rule_id: str
    ) -> None:
        assert map_controls(tool, rule_id) == ()

    @pytest.mark.parametrize(
        ("tool", "rule_id"),
        [
            ("unknown-scanner", "RULE-XYZ-999"),
            ("", "UNMAPPED-RULE-42"),
            ("checkov", "CKV_CUSTOM_999"),
            ("trivy", "AVD-CUSTOM-999"),
            ("prowler", "CUSTOM_UNMAPPED_CHECK"),
            ("cloud-custodian", "CUSTOM-UNMAPPED-POLICY"),
            ("cfn-lint", "CUSTOM_RULE"),
            ("cfn-lint", "E123"),  # too short
            ("cfn-lint", "E12345"),  # too long
            ("cfn-lint", "X1234"),  # invalid severity prefix
        ],
    )
    def test_unknown_non_keyword_rules_return_empty(self, tool: str, rule_id: str) -> None:
        assert map_controls(tool, rule_id) == ()

    def test_semgrep_unknown_rule_falls_back_to_secure_coding(self) -> None:
        controls = map_controls("semgrep", "org.custom.totally-opaque-rule-42")
        _assert_canonical_tuple(controls)
        assert controls == tuple(sorted(set(crosswalk._SECURE_CODING)))

    def test_semgrep_keyword_rule_does_not_force_secure_coding_fallback(self) -> None:
        controls = map_controls("semgrep", "org.custom.hardcoded-password-check")
        _assert_canonical_tuple(controls)
        assert controls == tuple(sorted(set(crosswalk._SECRETS_MANAGEMENT)))

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: normalize_tool_name matches alias prefixes with raw "
            "startswith() and no delimiter boundary, allowing unrelated tool names "
            "to spoof canonical scanners (e.g. 'semgrepper' -> 'semgrep' inherits "
            "_SECURE_CODING fallback on unknown rules)."
        ),
    )
    @pytest.mark.parametrize(
        "spoofed_tool",
        ["semgrepper", "c7not-custodian", "trivybox", "cfnlint2", "checkov\u200b"],
    )
    def test_tool_prefix_spoofing_rejected(self, spoofed_tool: str) -> None:
        canonical = normalize_tool_name(spoofed_tool)
        assert canonical not in set(crosswalk._TOOL_ALIASES.values())

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: 'semgrepper' spoofs 'semgrep' via startswith() and "
            "falsely maps opaque unknown rules to _SECURE_CODING."
        ),
    )
    def test_spoofed_semgrep_does_not_inherit_fallback_controls(self) -> None:
        assert map_controls("semgrepper", "OPAQUE-RULE-999") == ()

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: _RULE_ONLY_INDEX leaks short generic cfn-lint IDs "
            "('E1019', 'E3001', 'W2001') across unrelated/unknown scanners."
        ),
    )
    @pytest.mark.parametrize("rule_id", ["E1019", "E3001", "W2001"])
    def test_generic_cfn_lint_ids_do_not_leak_to_other_tools(self, rule_id: str) -> None:
        assert map_controls("eslint", rule_id) == ()

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: 10/11 _KEYWORD_PATTERNS lack word boundaries (\\b), "
            "causing false-positive compliance mappings on benign substrings "
            "(oracle->acl, catalog->log, miami->iam, medieval->eval, "
            "10.0.0.0->0.0.0.0)."
        ),
    )
    @pytest.mark.parametrize(
        "benign_rule_id",
        [
            "oracle-db-naming-convention",
            "catalog-item-format",
            "miami-region-style",
            "medieval-font-lint",
            "vpc-cidr-10.0.0.0-16-private",
        ],
    )
    def test_benign_substring_rules_do_not_false_positive(
        self, benign_rule_id: str
    ) -> None:
        assert map_controls("custom-linter", benign_rule_id) == ()

    @pytest.mark.xfail(
        strict=True,
        reason=(
            "REDTEAM FINDING: bare/malformed prefixes ('CVE-', 'CVE-invalid', "
            "'GHSA-', 'CKV_SECRET_') bypass structured format validation via "
            "startswith() and emit full control bundles."
        ),
    )
    @pytest.mark.parametrize(
        "malformed_prefix_rule",
        ["CVE-", "CVE-not-a-year", "GHSA-", "CKV_SECRET_"],
    )
    def test_malformed_prefix_rules_do_not_match(
        self, malformed_prefix_rule: str
    ) -> None:
        assert map_controls("trivy", malformed_prefix_rule) == ()


class TestDeterminismAndTupleInvariants:
    """Sorted, deduplicated, deterministic tuple guarantees."""

    def test_no_silent_rule_id_collisions_in_rule_only_index(self) -> None:
        seen: dict[str, tuple[str, tuple[str, ...]]] = {}
        for (tool, rule_id), controls in crosswalk._EXACT_TOOL_RULES.items():
            if rule_id in seen:
                prev_tool, prev_controls = seen[rule_id]
                assert controls == prev_controls, (
                    f"Rule {rule_id!r} collides across {prev_tool!r} and {tool!r} "
                    f"with different control sets"
                )
            seen[rule_id] = (tool, controls)

    def test_multi_keyword_union_is_sorted_deduplicated_and_order_independent(
        self,
    ) -> None:
        tokens = [
            "vuln",
            "secret",
            "tls",
            "encrypt",
            "public",
            "ssh",
            "mfa",
            "iam",
            "logging",
            "backup",
            "sqli",
        ]
        forward = map_controls("custom", "-".join(tokens))
        reverse = map_controls("custom", "-".join(reversed(tokens)))
        duplicated = map_controls("custom", "-".join(tokens + tokens))

        _assert_canonical_tuple(forward)
        assert forward == reverse == duplicated
        assert len(forward) > len(crosswalk._VULNERABILITY_MGMT)

    def test_exact_match_takes_precedence_over_keyword_fallback(self) -> None:
        # IAM_NO_ROOT_ACCESS_KEY contains 'iam' and 'root', and maps via exact table.
        got = map_controls("prowler", "IAM_NO_ROOT_ACCESS_KEY")
        _assert_canonical_tuple(got)
        assert got == tuple(sorted(set(crosswalk._IAM_LEAST_PRIVILEGE)))

    def test_fuzz_arbitrary_inputs_never_crash_and_remain_deterministic(self) -> None:
        rng = random.Random(20261216)
        alphabet = (
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            " _-.:/\t\n\x00\u200b\u0661\u0131\u212a"
        )
        edge_cases = [
            ("", ""),
            ("\x00", "\x00"),
            ("tr\u0131vy", "cve-2024-0001"),
            ("CHECKOV", "CKV_AWS_" + "9" * 1000),
            ("semgrep", "a" * 5000),
        ]
        for _ in range(250):
            tool = "".join(rng.choices(alphabet, k=rng.randint(0, 32)))
            rule_id = "".join(rng.choices(alphabet, k=rng.randint(0, 64)))
            edge_cases.append((tool, rule_id))

        for tool, rule_id in edge_cases:
            first = map_controls(tool, rule_id)
            second = map_controls(tool, rule_id)
            _assert_canonical_tuple(first)
            assert first == second
