# Klaron

**Open-source AWS compliance scanner for NIS2 and ISO 27001.**

Run one command, get a clear report of what's missing, what's misconfigured, and
what to fix — each finding mapped directly to a specific NIS2 article or ISO 27001
control. Built from the ground up for the EU market, at a fraction of the price of
enterprise compliance suites.

```bash
klaron scan --framework nis2
```

## Why Klaron

- **NIS2-first.** Every check cites the exact NIS2 article (Directive (EU) 2022/2555)
  and Implementing Regulation (EU) 2024/2690 measure — language your auditor recognizes.
- **Honest coverage.** Controls with no mapped check are shown as *"not assessed"*,
  never hidden. You always know what Klaron did and didn't look at.
- **Read-only & least-privilege.** Klaron never changes your infrastructure. It needs
  only the read permissions in [`docs/iam-policy.json`](docs/iam-policy.json).
- **CI-friendly.** JSON output and `--fail-on-gap` let you gate pipelines on compliance.

## See it in 10 seconds (no AWS account needed)

```bash
pip install -e ".[demo]"
klaron demo
```

`klaron demo` scans a fake, in-memory AWS account seeded with a realistic mix of
compliant and misconfigured resources, and prints a full NIS2 + ISO 27001 report —
so you can see exactly what Klaron produces before pointing it at real infrastructure.

## Install

```bash
pipx install klaron        # once published to PyPI
# or, from a clone:
pip install -e ".[dev]"
```

## Usage

```bash
klaron scan                          # NIS2, default region, Markdown to stdout
klaron scan -f nis2 -r eu-west-1 -r eu-central-1
klaron scan --format json -o report.json
klaron scan --fail-on-gap            # exit 1 if any gaps (for CI)

klaron checks                        # list all available checks
klaron frameworks                    # list frameworks & control coverage
```

Klaron uses your ambient AWS credentials (env vars, `--profile`, or instance role).

## What it checks today (Phase 0)

| Check | Service | NIS2 | ISO 27001:2022 |
|-------|---------|------|----------------|
| S3 default encryption | S3 | Art 21(2)(h) | A.8.24 |
| S3 public access block | S3 | Art 21(2)(d) | A.8.20 |
| Root account MFA | IAM | Art 21(2)(i) | A.8.5 |
| IAM password policy | IAM | Art 21(2)(i) | A.5.17 |
| CloudTrail enabled | CloudTrail | Art 21(2)(f) | A.8.15 |
| EBS encryption by default | EC2 | Art 21(2)(h) | A.8.24 |

See [`PLAN.md`](PLAN.md) for the architecture and roadmap.

## Free vs. Pro

| | Free (OSS) | Pro |
|--|--|--|
| NIS2 checks & mappings | ✅ | ✅ |
| Markdown & JSON reports | ✅ | ✅ |
| ISO 27001 reports | mappings open | ✅ rendered |
| PDF / auditor reports | | ✅ |
| Multi-account scanning | | ✅ |
| Scheduled scans & dashboard | | ✅ |

## Develop

```bash
pip install -e ".[dev]"
pytest
```

Adding a check is two steps: write a `Check` subclass in `klaron/checks/`, then map
it to controls in `klaron/frameworks/*.yaml`. No framework knowledge needed to add a check.

## License

Apache-2.0. Paid features are gated by license key, not by license restriction —
the whole scanner and all mappings are open.
