# Klaron — Architecture & Roadmap

> Open-source CLI that scans AWS infrastructure and reports compliance gaps against **NIS2** and **ISO 27001**.

---

## 1. Design principles

1. **The mapping is the product.** The scanner is a commodity (Prowler exists). Klaron's value is the *quality* of NIS2 control mappings — every finding cites the specific NIS2 article + Implementing Regulation (EU) 2024/2690 measure, in language an EU auditor recognizes. Invest disproportionately here.
2. **Checks are data + a tiny function.** Adding a check should be trivial for a contributor: write one function that returns pass/fail evidence, and one YAML entry that maps it to frameworks. No framework knowledge required to contribute a check.
3. **Read-only, least-privilege.** Klaron never mutates infrastructure. It needs only AWS read/list/describe permissions. Ship a documented minimal IAM policy.
4. **Free core stays genuinely useful.** Markdown reports + NIS2 checks must stand alone. Paid tier adds convenience and scale (PDF, multi-account, scheduling, dashboard, ISO 27001), not the only path to value.

---

## 2. Core domain model

```
Check        — a single testable assertion about AWS state
               (e.g. "all S3 buckets have default encryption enabled")
Finding      — the result of running a Check against one account/region:
               PASS | FAIL | ERROR | NOT_APPLICABLE, plus evidence (resource IDs, config)
Control      — a requirement in a framework (NIS2 article / ISO 27001 Annex A control)
Mapping      — many-to-many link: which Checks satisfy which Controls
Report       — aggregated Findings grouped by framework Control, rendered (md/pdf/json)
```

A Control can be covered by several Checks; a Check can satisfy several Controls across frameworks. The mapping layer is **declarative YAML**, kept separate from check code so compliance experts can edit it without touching Python.

---

## 3. Repository layout

```
klaron/
├── pyproject.toml              # packaging, deps, console_scripts entrypoint
├── README.md
├── LICENSE                     # Apache-2.0 (permissive, contributor-friendly)
├── klaron/
│   ├── __init__.py
│   ├── cli.py                  # Typer app: `klaron scan`, `klaron checks`, etc.
│   ├── aws/
│   │   ├── session.py          # boto3 session/credential resolution, region handling
│   │   └── clients.py          # cached client factory
│   ├── checks/
│   │   ├── base.py             # Check ABC, registry/decorator, Finding dataclass
│   │   ├── s3.py               # s3_default_encryption, s3_public_access_block, ...
│   │   ├── iam.py              # root_mfa, password_policy, ...
│   │   ├── cloudtrail.py       # cloudtrail_enabled, ...
│   │   └── ec2.py              # ebs_encryption_by_default, ...
│   ├── frameworks/
│   │   ├── loader.py           # load + validate mapping YAML
│   │   ├── nis2.yaml           # control catalog + check→control mappings
│   │   └── iso27001.yaml       # (paid gate at report level, mappings still OSS)
│   ├── engine.py               # orchestrates: select checks → run → collect Findings
│   ├── report/
│   │   ├── markdown.py         # free
│   │   ├── json.py             # free (machine-readable, for CI)
│   │   └── pdf.py              # paid (license-gated)
│   └── licensing.py            # simple feature gate for paid features
├── tests/
│   ├── conftest.py             # moto/botocore Stubber fixtures
│   └── checks/...              # one test per check, mocked AWS
└── docs/
    └── iam-policy.json         # minimal read-only policy to run Klaron
```

---

## 4. Check architecture (the contributor contract)

```python
@register
class S3DefaultEncryption(Check):
    id = "s3_default_encryption"
    title = "S3 buckets enforce default encryption"
    service = "s3"
    severity = "high"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        for bucket in ctx.s3.list_buckets()["Buckets"]:
            ... # describe, evaluate
            findings.append(Finding(check_id=self.id, resource=name,
                                    status=status, evidence={...}))
        return findings
```

- `@register` adds the check to a global registry; `klaron checks` lists them.
- A check returns **per-resource** findings so reports can show exactly which bucket failed.
- `ScanContext` holds the boto3 session + cached clients + target regions, so checks never manage credentials themselves.

### Mapping YAML (NIS2 example)

```yaml
framework: NIS2
version: "2024-2690"
controls:
  - id: "art21.2.h"
    title: "Use of cryptography and encryption"
    source: "NIS2 Art. 21(2)(h) / Impl. Reg. 2024/2690 §6.8"
    checks: [s3_default_encryption, ebs_encryption_by_default]
  - id: "art21.2.f"
    title: "Policies on assessing effectiveness of risk-management measures"
    checks: [cloudtrail_enabled]
```

A Control with **zero passing checks** = a gap. A Control with **no mapped checks at all** = "not assessed by Klaron" (shown honestly, not hidden — auditors care about coverage claims).

---

## 5. First vertical slice (this session's target, once approved)

`klaron scan` end-to-end with 6 real checks:

| Check | Service | NIS2 | ISO 27001 (Annex A:2022) |
|-------|---------|------|--------------------------|
| `s3_default_encryption` | S3 | Art 21(2)(h) | A.8.24 |
| `s3_public_access_block` | S3 | Art 21(2)(d) | A.8.20 |
| `root_mfa_enabled` | IAM | Art 21(2)(i) | A.8.5 |
| `iam_password_policy` | IAM | Art 21(2)(i) | A.5.17 |
| `cloudtrail_enabled` | CloudTrail | Art 21(2)(f) | A.8.15 |
| `ebs_encryption_by_default` | EC2 | Art 21(2)(h) | A.8.24 |

Output: a Markdown report grouped by framework → control → findings, with a summary header (X/Y controls covered, N gaps). JSON output flag for CI.

**Done = ** you can point it at a real AWS account (or a moto-mocked one in tests) and get a meaningful gap report.

---

## 6. Roadmap (free vs. paid)

### Phase 0 — Foundation *(slice above)*
Project scaffold, CLI, check registry, 6 checks, NIS2+ISO mappings, Markdown+JSON reports, tests with mocked AWS, minimal IAM policy doc.

### Phase 1 — Breadth & polish *(free)*
- 25–40 checks across S3, IAM, EC2/EBS, RDS, CloudTrail, Config, KMS, GuardDuty, VPC.
- Complete NIS2 control catalog with honest coverage reporting.
- `--region`, `--services`, `--severity` filters; `--fail-on` exit codes for CI gating.
- Caching boto3 calls; parallel check execution.

### Phase 2 — Monetization hooks *(paid)*
- **PDF reports** (branded, auditor-ready) — license-gated via `licensing.py`.
- **Multi-account** scanning (assume-role across an AWS Org).
- **Scheduled scans** (run in CI/cron, diff against last run, alert on regressions).
- **ISO 27001** report tier gated; mappings remain in OSS repo for transparency.

### Phase 3 — Dashboard *(paid SaaS)*
- Upload/forward JSON findings to a hosted web dashboard (trend over time, evidence export, audit packs). Separate repo/service; CLI stays the open-source ingest point.

---

## 7. Key decisions locked

- **Language:** Python 3.11+, Typer (CLI), boto3 (AWS), Rich (terminal output).
- **License:** Apache-2.0 (permissive — encourages adoption; paid features gated by license key, not by license restriction).
- **Testing:** `moto` / botocore `Stubber` — no live AWS needed in CI.
- **Distribution:** PyPI + `pipx install klaron`.

## 8. Open questions to resolve before/while building

1. **Paid gating mechanism** — license key file? Online activation? Keep it dead simple for v1 (offline key, signed).
2. **NIS2 mapping source of truth** — who owns/maintains the control catalog? This is the moat; consider a versioned, citable mapping doc.
3. **Org distribution** — `klaron.dev` site: docs + download + (later) dashboard signup.
4. **Naming of paid product** — "Klaron Pro" / "Klaron Cloud"?
