# waiverctl

**Git-native, SoD-verified Exception-as-Code & Risk-Acceptance Gate** for **OASIS SARIF 2.1.0**, **NIST OSCAL 1.1.2 (Assessment Results + POA&M)**, and **SOC 2 / ISO 27001:2022 / EU DORA** audit registers.

`waiverctl` turns ad-hoc scanner ignore comments (`# checkov:skip`, `# trivy:ignore`) into **governed, time-boxed, cryptographically signed, Segregation-of-Duties (SoD) verified** risk acceptances tracked in Git and compiled into auditor-ready compliance artifacts.

## Architecture

```mermaid
flowchart LR
    subgraph Scanners["Multi-Scanner Ingestion"]
        S1["Checkov / Trivy / Semgrep<br/>(SARIF 2.1.0)"]
        S2["Prowler<br/>(OCSF JSON)"]
        S3["Cloud Custodian<br/>(JSON)"]
    end

    subgraph Core["waiverctl Deterministic Core"]
        ING["ingest.py + crosswalk.py<br/>Canonical FindingIR & SHA-256 Fingerprints"]
        GOV["govern.py<br/>Fail-Closed Gate, Semantic Diff & SoD"]
        CRY["crypto.py<br/>Ed25519 Approvals & DSSE Envelope"]
    end

    subgraph Policies["Git-Native Inputs"]
        EX["exceptions.yml<br/>(TTL, Scope, Ticket, Compensating Control)"]
        POL["policy.yml<br/>(Max TTL, Allowed Approvers, No Wildcards)"]
    end

    subgraph Outputs["Auditor-Ready Artifacts"]
        O1["Enriched SARIF 2.1.0<br/>(external suppressions[])"]
        O2["NIST OSCAL 1.1.2<br/>Assessment Results & POA&M"]
        O3["Audit Registers (JSON + MD)<br/>SOC 2 / ISO 27001 / DORA + Type II Diff"]
        O4["DSSE Evidence Envelope<br/>(SHA-256 Manifest + Ed25519 Sig)"]
    end

    S1 --> ING
    S2 --> ING
    S3 --> ING
    ING --> GOV
    EX --> GOV
    POL --> GOV
    CRY --> GOV
    GOV --> O1
    GOV --> O2
    GOV --> O3
    GOV --> O4
```

## Key Governance Invariants

- **Fail-Closed Segregation of Duties (SoD):** Requester cannot approve their own exception (`NFKC` + casefolded identity comparison); PR author cannot self-approve risk-increasing mutations (`add`, `extend_ttl`, `widen_scope`, `raise_max_matches`).
- **Drift-Resistant Fingerprinting:** `sha256(tool | rule_id | anchor)` excludes volatile line numbers so routine refactors do not invalidate active waivers.
- **Anti-Scope-Creep & Anti-Wildcard:** Blanket wildcards (`*`, `**/*`) are rejected, and every waiver enforces `max_matches` (default `1`). Exceeding `max_matches` marks the waiver `scope_creep` and revokes suppression.
- **Strict TTL & Renewal Caps:** Per-severity maximum TTLs (`critical: 14d`, `high: 30d`, `medium: 90d`, `low: 180d`), stricter glob caps, and bounded renewals. Expired waivers automatically stop suppressing findings and convert into open OSCAL POA&M items.
- **Cryptographic Non-Repudiation:** Optional Ed25519 detached approval signatures bound to `(exception_id, rule_id, scope, expires_at, approver)` plus a DSSEv1 SHA-256 evidence envelope over all emitted artifacts.

## Quickstart

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync --dev
```

Run the one-command live demo against the bundled multi-scanner fixtures in `examples/` (Checkov SARIF, Trivy SARIF, Prowler OCSF, Cloud Custodian JSON, `exceptions.yml`, and `policy.yml`):

```bash
uv run waiverctl --demo --out-dir demo-artifacts
```

This compiles:
- `demo-artifacts/gate-report.json` — deterministic policy gate verdict
- `demo-artifacts/checkov.waived.sarif.json` & `demo-artifacts/trivy.waived.sarif.json` — SARIF 2.1.0 with `suppressions[]` injected only for valid active waivers
- `demo-artifacts/oscal-assessment-results.json` & `demo-artifacts/oscal-poam.json` — JSON-Schema-validated NIST OSCAL 1.1.2 documents
- `demo-artifacts/audit-register.json` & `demo-artifacts/audit-register.md` — SOC 2, ISO 27001:2022, DORA, and NIST 800-53 compliance registers
- `demo-artifacts/evidence-envelope.json` — DSSEv1 SHA-256 integrity manifest

## CLI Subcommands

| Command | Purpose |
| :--- | :--- |
| `waiverctl gate` | Evaluate findings against `exceptions.yml` + `policy.yml` (exit `0` on pass, `1` on fail, `2` on error). Supports `--out-dir`, `--base-exceptions`, `--pr-author`, `--pr-approver`, `--signatures`, `--previous-report`, `--format {text,json,markdown}`, `--demo`. |
| `waiverctl compile` | Compile full SARIF 2.1.0, NIST OSCAL 1.1.2 AR + POA&M, audit registers, and DSSE envelope into `--out-dir`. |
| `waiverctl sign` | Generate Ed25519 keypairs (`--keygen`), sign exception approvals (`--private-key`), or verify detached signatures (`--verify`). |
| `waiverctl diff` | Compute semantic risk-delta diff between `--base` and `--head` exception manifests (`--fail-on-risk-increase` for PR checks). |
| `waiverctl crosswalk` | Map `--tool` + `--rule` or full `--findings` reports to SOC 2, ISO 27001:2022, NIST 800-53 Rev. 5, and EU DORA controls. |

## Live Demo Walkthrough

```bash
# 1. Generate an Ed25519 approver keypair and sign examples/exceptions.yml
uv run waiverctl sign --keygen --private-key approver.pem --public-key approver.pub.pem
uv run waiverctl sign --exceptions examples/exceptions.yml --private-key approver.pem --out signatures.json
uv run waiverctl sign --verify --exceptions examples/exceptions.yml --signatures signatures.json

# 2. Inspect compliance crosswalks across Checkov, Trivy, Prowler, and Cloud Custodian
uv run waiverctl crosswalk --demo

# 3. Run the fail-closed policy gate and emit all compliance artifacts
uv run waiverctl gate --demo \
  --signatures signatures.json \
  --signing-key approver.pem \
  --now 2026-12-15T00:00:00Z \
  --out-dir demo-artifacts
```

In `examples/exceptions.yml`:
- `EXC-2026-001` (`CKV_AWS_18`, Checkov) and `EXC-2026-002` (`CVE-2024-45337`, Trivy) are **active**, SoD-verified, and validly suppress their matched findings (emitting `deviation-approved` OSCAL risks and SARIF `suppressions[]`).
- `EXC-2026-003` (`CKV_AWS_24`, Checkov) is **expired** (`2026-09-25T00:00:00Z`), so it stops suppressing the SSH ingress finding and surfaces as an **open** OSCAL POA&M item that fails the gate.

## GitHub Action Usage

```yaml
name: Risk-Acceptance Gate
on: [pull_request]

jobs:
  waiver-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Evaluate waivers & compile compliance evidence
        uses: ./
        with:
          findings: "examples/checkov.sarif.json examples/trivy.sarif.json examples/prowler.ocsf.json examples/custodian.json"
          exceptions: "examples/exceptions.yml"
          policy: "examples/policy.yml"
          pr-author: ${{ github.actor }}
          system-name: "payments-platform"
          out-dir: "waiverctl-artifacts"
          fail-on-gate: "true"
```

## Development & Verification

```bash
uv run ruff check
uv run mypy src
uv run pytest
```
