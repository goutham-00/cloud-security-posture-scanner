"""Pure security checks.

Every function here takes plain Python data (dicts/lists) and returns a list of
Finding objects. None of them talk to AWS, which keeps them fast to unit test
and easy to reason about. The boto3 calls live in collectors.py.
"""

from __future__ import annotations

from typing import Any, Iterable

from .models import Finding, Severity

# Ports that should almost never be reachable from the whole internet.
SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MS SQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# --------------------------------------------------------------------------
# S3
# --------------------------------------------------------------------------
def check_s3_bucket(bucket: dict) -> list[Finding]:
    """bucket keys: name, public_access_block (dict|None), policy_is_public,
    acl_is_public, versioning ("Enabled"/"Suspended"/None)."""
    name = bucket["name"]
    resource = f"s3://{name}"
    findings: list[Finding] = []

    pab = bucket.get("public_access_block")
    required = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )
    if not pab or not all(pab.get(key) for key in required):
        missing = list(required) if not pab else [k for k in required if not pab.get(k)]
        findings.append(
            Finding(
                "S3-001",
                Severity.HIGH,
                resource,
                "S3 Block Public Access is not fully enabled",
                "Missing settings: " + ", ".join(missing),
                "Enable all four Block Public Access settings on the bucket "
                "(or at the account level) unless the bucket must be public.",
            )
        )

    if bucket.get("policy_is_public") or bucket.get("acl_is_public"):
        how = []
        if bucket.get("policy_is_public"):
            how.append("bucket policy")
        if bucket.get("acl_is_public"):
            how.append("ACL")
        findings.append(
            Finding(
                "S3-002",
                Severity.CRITICAL,
                resource,
                "S3 bucket is publicly accessible",
                "Public access granted via " + " and ".join(how) + ".",
                "Remove the public grant, turn on Block Public Access, and serve "
                "public content through CloudFront with Origin Access Control instead.",
            )
        )

    if bucket.get("versioning") != "Enabled":
        findings.append(
            Finding(
                "S3-003",
                Severity.LOW,
                resource,
                "S3 versioning is not enabled",
                "Without versioning, overwritten or deleted objects cannot be recovered.",
                "Enable bucket versioning (and consider MFA Delete or Object Lock "
                "for critical data).",
            )
        )
    return findings


# --------------------------------------------------------------------------
# Security groups
# --------------------------------------------------------------------------
def _rule_open_to_world(rule: dict) -> bool:
    cidrs = set(_as_list(rule.get("cidrs"))) | set(_as_list(rule.get("ipv6_cidrs")))
    return bool(cidrs & WORLD_CIDRS)


def check_security_group(sg: dict) -> list[Finding]:
    """sg keys: id, name, rules=[{protocol, from_port, to_port, cidrs, ipv6_cidrs}].
    Only inbound (ingress) rules should be passed in."""
    sg_id = sg["id"]
    label = f"{sg_id} ({sg.get('name', '')})".strip()
    findings: list[Finding] = []
    seen: set[tuple] = set()

    for rule in sg.get("rules", []):
        if not _rule_open_to_world(rule):
            continue
        protocol = str(rule.get("protocol"))

        if protocol == "-1":
            key = ("all",)
            if key not in seen:
                seen.add(key)
                findings.append(
                    Finding(
                        "SG-002",
                        Severity.CRITICAL,
                        label,
                        "Security group allows ALL traffic from the internet",
                        "An ingress rule allows every protocol and port from 0.0.0.0/0 or ::/0.",
                        "Delete the rule and allow only the specific ports and source "
                        "ranges the workload needs.",
                    )
                )
            continue

        if protocol not in ("tcp", "6"):
            continue
        lo, hi = rule.get("from_port"), rule.get("to_port")
        if lo is None or hi is None:
            continue
        for port, service in SENSITIVE_PORTS.items():
            if lo <= port <= hi and ("port", port) not in seen:
                seen.add(("port", port))
                findings.append(
                    Finding(
                        "SG-001",
                        Severity.HIGH,
                        label,
                        f"{service} (port {port}) is open to the internet",
                        f"Ingress rule covering ports {lo}-{hi} allows 0.0.0.0/0 or ::/0.",
                        "Restrict the source to a trusted IP range or VPN, or use AWS "
                        "Systems Manager Session Manager instead of exposing the port.",
                    )
                )
    return findings


# --------------------------------------------------------------------------
# IAM
# --------------------------------------------------------------------------
def check_iam_policy(policy: dict) -> list[Finding]:
    """policy keys: name, document (parsed IAM policy JSON).

    Note: NotAction / NotResource statements are not analysed in this version.
    """
    name = policy["name"]
    resource = f"iam-policy/{name}"
    document = policy.get("document") or {}
    findings: list[Finding] = []

    for stmt in _as_list(document.get("Statement")):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        all_resources = "*" in resources

        if "*" in actions and all_resources:
            findings.append(
                Finding(
                    "IAM-001",
                    Severity.CRITICAL,
                    resource,
                    "IAM policy grants full administrator access",
                    'Statement allows Action "*" on Resource "*".',
                    "Replace with least-privilege permissions scoped to the "
                    "specific actions and resources required.",
                )
            )
        elif all_resources and any(a == "*" or a.endswith(":*") for a in actions):
            wild = [a for a in actions if a == "*" or a.endswith(":*")]
            findings.append(
                Finding(
                    "IAM-002",
                    Severity.HIGH,
                    resource,
                    "IAM policy uses wildcard actions on all resources",
                    "Wildcard action(s): " + ", ".join(wild) + ' on Resource "*".',
                    "List only the actions needed and restrict Resource to specific ARNs.",
                )
            )
    return findings


def check_root_account(summary: dict) -> list[Finding]:
    """summary: the dict returned by iam.get_account_summary()['SummaryMap']."""
    findings: list[Finding] = []
    if not summary.get("AccountMFAEnabled"):
        findings.append(
            Finding(
                "IAM-003",
                Severity.CRITICAL,
                "root account",
                "Root account does not have MFA enabled",
                "The root user has unrestricted access, and a stolen password alone is enough.",
                "Enable a hardware or virtual MFA device on the root user and avoid "
                "using root for daily work.",
            )
        )
    if summary.get("AccountAccessKeysPresent"):
        findings.append(
            Finding(
                "IAM-004",
                Severity.CRITICAL,
                "root account",
                "Root account has active access keys",
                "Long-lived root access keys can be used from anywhere if leaked.",
                "Delete the root access keys and use IAM roles or IAM Identity Center.",
            )
        )
    return findings


def check_iam_user(user: dict) -> list[Finding]:
    """user keys: name, has_console_password, mfa_enabled."""
    if user.get("has_console_password") and not user.get("mfa_enabled"):
        return [
            Finding(
                "IAM-005",
                Severity.HIGH,
                f"iam-user/{user['name']}",
                "IAM user can sign in to the console without MFA",
                "The user has a console password but no MFA device registered.",
                "Require MFA for this user, or move to IAM Identity Center with MFA enforced.",
            )
        ]
    return []


# --------------------------------------------------------------------------
# EBS
# --------------------------------------------------------------------------
def check_ebs_volume(volume: dict) -> list[Finding]:
    """volume keys: id, encrypted."""
    if not volume.get("encrypted"):
        return [
            Finding(
                "EBS-001",
                Severity.MEDIUM,
                f"ebs/{volume['id']}",
                "EBS volume is not encrypted",
                "Data at rest on this volume (and its snapshots) is unencrypted.",
                "Create an encrypted copy via snapshot, and turn on EBS encryption by "
                "default for the region.",
            )
        ]
    return []


def run_checks(inventory: dict) -> list[Finding]:
    """Run every check over an inventory produced by collectors.collect_all()."""
    findings: list[Finding] = []
    # An empty summary means the data could not be collected (e.g. access denied),
    # not that MFA is off, so skip rather than report a false positive.
    if inventory.get("root_summary"):
        findings += check_root_account(inventory["root_summary"])
    for user in inventory.get("iam_users", []):
        findings += check_iam_user(user)
    for policy in inventory.get("iam_policies", []):
        findings += check_iam_policy(policy)
    for bucket in inventory.get("s3_buckets", []):
        findings += check_s3_bucket(bucket)
    for sg in inventory.get("security_groups", []):
        findings += check_security_group(sg)
    for volume in inventory.get("ebs_volumes", []):
        findings += check_ebs_volume(volume)
    return sorted(findings, key=lambda f: (-int(f.severity), f.check_id, f.resource))
