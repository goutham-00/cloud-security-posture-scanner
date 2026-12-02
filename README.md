# Cloud Security Posture Scanner (cspscan)

[![CI](https://github.com/goutham-00/cloud-security-posture-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/goutham-00/cloud-security-posture-scanner/actions)

A small, **read-only** scanner that finds common AWS misconfigurations, explains why each one is risky, and tells you how to fix it. It writes JSON and HTML reports and can fail a CI pipeline when serious issues appear.

> **Demo:** _add a screenshot or GIF of `reports/report.html` here (see "Adding a demo" below)._

## What it checks

| ID | Severity | What |
|----|----------|------|
| S3-001 | High | S3 Block Public Access not fully enabled |
| S3-002 | Critical | Bucket is publicly accessible (policy or ACL) |
| S3-003 | Low | Bucket versioning not enabled |
| SG-001 | High | Sensitive port (SSH, RDP, DB ports, etc.) open to `0.0.0.0/0` or `::/0` |
| SG-002 | Critical | Security group allows all traffic from the internet |
| IAM-001 | Critical | Customer-managed policy grants `Action: *` on `Resource: *` |
| IAM-002 | High | Wildcard actions (e.g. `s3:*`) on all resources |
| IAM-003 | Critical | Root account has no MFA |
| IAM-004 | Critical | Root account has active access keys |
| IAM-005 | High | IAM user can sign in to the console without MFA |
| EBS-001 | Medium | EBS volume is not encrypted |

The score starts at 100 and drops by 20 / 10 / 4 / 1 for each critical / high / medium / low finding.

## Design

```
 AWS account            collectors.py            checks.py             report.py
┌────────────┐  boto3  ┌──────────────┐  dicts  ┌───────────┐ Findings ┌───────────┐
│ IAM S3 EC2 │ ──────► │ read-only    │ ──────► │ pure      │ ───────► │ JSON/HTML │
└────────────┘         │ List/Get/    │         │ functions │          │ + score   │
                       │ Describe     │         │ (no AWS)  │          └───────────┘
                       └──────────────┘         └───────────┘
```

- **Collectors and checks are separate.** `checks.py` only works on plain dicts, so every rule is unit-tested without AWS credentials, mocks, or network access.
- **Read-only.** The scanner only calls `List*`, `Get*` and `Describe*` APIs. It never changes your account.
- **Partial access is fine.** If one service is denied, it prints a warning and continues with the rest.
- **Reports escape all values** before writing HTML, because resource names are attacker-controlled data.

## Install and run

```bash
git clone https://github.com/goutham-00/cloud-security-posture-scanner.git
cd cloud-security-posture-scanner
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# uses your normal AWS credentials (env vars, ~/.aws, SSO, ...)
cspscan --profile my-sandbox --region us-east-1
```

Options:

```
--profile NAME      AWS profile to use
--region REGION     Region for EC2 checks
--format            json | html | both | none   (default: both)
--output-dir DIR    where reports go            (default: ./reports)
--fail-on LEVEL     low | medium | high | critical (default: high)
```

Exit code is `0` if clean, `1` if a finding meets `--fail-on`, `2` if the scan could not run. That makes it usable as a pipeline gate.

### Minimum IAM permissions

The `SecurityAudit` AWS-managed policy covers everything the scanner reads. A tighter custom policy needs:
`iam:GetAccountSummary`, `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListPolicies`, `iam:GetPolicyVersion`, `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketVersioning`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`.

## Try it safely with the vulnerable lab

`lab/` contains Terraform that creates deliberately insecure resources so you can see real findings.

```bash
cd lab
terraform init
terraform apply          # use a throwaway sandbox account only
cd .. && cspscan --region us-east-1
cd lab && terraform destroy   # always clean up
```

Expected findings: `S3-001, S3-002, S3-003, SG-001 (x2), IAM-001, EBS-001`.
No EC2 instance is launched and the bucket stays empty.

## Tests

```bash
pytest -v
```

- `tests/test_checks.py` and `tests/test_scoring_and_report.py` need no AWS libraries or credentials.
- `tests/test_collectors_moto.py` runs the full collector + check pipeline against [moto](https://github.com/getmoto/moto), a mocked AWS. It is skipped automatically if moto isn't installed.
- GitHub Actions runs the suite on every push (`.github/workflows/ci.yml`).

## Limitations (and what I would build next)

- `NotAction` / `NotResource` IAM statements are not analysed yet.
- Only customer-managed IAM policies are scanned, not inline policies or AWS-managed ones.
- One region per run for EC2/EBS; multi-region sweeps are not implemented.
- Findings are not mapped to a framework (CIS AWS Foundations, etc.) yet.
- Ideas: CloudTrail / GuardDuty / Config enabled checks, SARIF output for the GitHub Security tab, severity suppression via a config file.

## What I learned

_Fill this in with your own words before sharing the repo. Interviewers read this section. Suggested prompts:_

- _Why is a public S3 bucket dangerous, and why do both policies and ACLs matter?_
- _What does least privilege mean for the IAM-001 / IAM-002 checks?_
- _Why separate data collection from check logic?_
- _What surprised you while building or testing this?_

## Adding a demo

1. Run the lab and the scanner, then open `reports/report.html` in a browser.
2. Take a screenshot (or record a short GIF) and save it as `docs/demo.png`.
3. Replace the demo placeholder near the top of this file with `![demo](docs/demo.png)`.

## Disclaimer

Only run this against AWS accounts you own or are explicitly authorised to assess.

## License

MIT
