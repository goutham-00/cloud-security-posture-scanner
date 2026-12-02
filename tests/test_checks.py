from cspscan.checks import (
    check_ebs_volume,
    check_iam_policy,
    check_iam_user,
    check_root_account,
    check_s3_bucket,
    check_security_group,
    run_checks,
)
from cspscan.models import Severity

FULL_PAB = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def ids(findings):
    return [f.check_id for f in findings]


# ---- S3 ------------------------------------------------------------------
def test_s3_secure_bucket_has_no_findings():
    bucket = {"name": "ok", "public_access_block": FULL_PAB, "versioning": "Enabled"}
    assert check_s3_bucket(bucket) == []


def test_s3_missing_public_access_block():
    bucket = {"name": "b", "public_access_block": None, "versioning": "Enabled"}
    findings = check_s3_bucket(bucket)
    assert ids(findings) == ["S3-001"]
    assert findings[0].severity == Severity.HIGH


def test_s3_partial_public_access_block_lists_missing_settings():
    pab = dict(FULL_PAB, BlockPublicPolicy=False)
    findings = check_s3_bucket({"name": "b", "public_access_block": pab, "versioning": "Enabled"})
    assert ids(findings) == ["S3-001"]
    assert "BlockPublicPolicy" in findings[0].detail
    assert "BlockPublicAcls" not in findings[0].detail


def test_s3_public_policy_is_critical():
    bucket = {
        "name": "b",
        "public_access_block": FULL_PAB,
        "policy_is_public": True,
        "versioning": "Enabled",
    }
    findings = check_s3_bucket(bucket)
    assert ids(findings) == ["S3-002"]
    assert findings[0].severity == Severity.CRITICAL
    assert "bucket policy" in findings[0].detail


def test_s3_versioning_suspended_or_missing_is_low():
    for state in (None, "Suspended"):
        findings = check_s3_bucket(
            {"name": "b", "public_access_block": FULL_PAB, "versioning": state}
        )
        assert ids(findings) == ["S3-003"]
        assert findings[0].severity == Severity.LOW


# ---- Security groups -----------------------------------------------------
def rule(protocol="tcp", lo=22, hi=22, cidrs=("0.0.0.0/0",), ipv6=()):
    return {
        "protocol": protocol,
        "from_port": lo,
        "to_port": hi,
        "cidrs": list(cidrs),
        "ipv6_cidrs": list(ipv6),
    }


def test_sg_ssh_open_to_world():
    findings = check_security_group({"id": "sg-1", "name": "web", "rules": [rule()]})
    assert ids(findings) == ["SG-001"]
    assert "SSH" in findings[0].title


def test_sg_ssh_restricted_cidr_is_fine():
    sg = {"id": "sg-1", "rules": [rule(cidrs=("10.0.0.0/16",))]}
    assert check_security_group(sg) == []


def test_sg_ipv6_world_is_detected():
    sg = {"id": "sg-1", "rules": [rule(cidrs=(), ipv6=("::/0",))]}
    assert ids(check_security_group(sg)) == ["SG-001"]


def test_sg_port_range_covers_multiple_sensitive_ports():
    sg = {"id": "sg-1", "rules": [rule(lo=20, hi=25)]}  # covers 21, 22, 23
    findings = check_security_group(sg)
    assert len(findings) == 3
    assert set(ids(findings)) == {"SG-001"}


def test_sg_web_ports_open_to_world_are_not_flagged():
    sg = {"id": "sg-1", "rules": [rule(lo=80, hi=80), rule(lo=443, hi=443)]}
    assert check_security_group(sg) == []


def test_sg_all_traffic_is_critical_and_reported_once():
    all_traffic = {"protocol": "-1", "from_port": None, "to_port": None,
                   "cidrs": ["0.0.0.0/0"], "ipv6_cidrs": ["::/0"]}
    findings = check_security_group({"id": "sg-1", "rules": [all_traffic, all_traffic]})
    assert ids(findings) == ["SG-002"]
    assert findings[0].severity == Severity.CRITICAL


def test_sg_udp_rule_is_ignored():
    sg = {"id": "sg-1", "rules": [rule(protocol="udp", lo=22, hi=22)]}
    assert check_security_group(sg) == []


# ---- IAM -----------------------------------------------------------------
def policy(statement):
    return {"name": "p", "document": {"Version": "2012-10-17", "Statement": statement}}


def test_iam_full_admin_is_critical():
    findings = check_iam_policy(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
    assert ids(findings) == ["IAM-001"]
    assert findings[0].severity == Severity.CRITICAL


def test_iam_service_wildcard_on_all_resources_is_high():
    findings = check_iam_policy(policy({"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}))
    assert ids(findings) == ["IAM-002"]


def test_iam_wildcard_on_specific_resource_is_not_flagged():
    stmt = {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::my-bucket/*"}
    assert check_iam_policy(policy(stmt)) == []


def test_iam_deny_statement_is_ignored():
    assert check_iam_policy(policy({"Effect": "Deny", "Action": "*", "Resource": "*"})) == []


def test_iam_handles_list_of_statements_and_missing_document():
    stmts = [
        {"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"},
        {"Effect": "Allow", "Action": "*", "Resource": ["*"]},
    ]
    assert ids(check_iam_policy(policy(stmts))) == ["IAM-001"]
    assert check_iam_policy({"name": "empty"}) == []


def test_root_without_mfa_and_with_access_keys():
    findings = check_root_account({"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1})
    assert set(ids(findings)) == {"IAM-003", "IAM-004"}


def test_root_secure():
    assert check_root_account({"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}) == []


def test_iam_user_console_without_mfa():
    user = {"name": "bob", "has_console_password": True, "mfa_enabled": False}
    assert ids(check_iam_user(user)) == ["IAM-005"]


def test_iam_user_programmatic_only_or_with_mfa_is_fine():
    assert check_iam_user({"name": "svc", "has_console_password": False, "mfa_enabled": False}) == []
    assert check_iam_user({"name": "amy", "has_console_password": True, "mfa_enabled": True}) == []


# ---- EBS -----------------------------------------------------------------
def test_ebs_unencrypted_flagged_encrypted_ok():
    assert ids(check_ebs_volume({"id": "vol-1", "encrypted": False})) == ["EBS-001"]
    assert check_ebs_volume({"id": "vol-2", "encrypted": True}) == []


# ---- Orchestration ---------------------------------------------------------
def test_run_checks_sorts_most_severe_first_and_handles_empty_inventory():
    # Missing/empty data (e.g. access denied) must not produce false positives.
    assert run_checks({}) == []
    assert run_checks({"root_summary": {}}) == []
    inventory = {
        "root_summary": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
        "ebs_volumes": [{"id": "vol-1", "encrypted": False}],
        "iam_policies": [policy({"Effect": "Allow", "Action": "*", "Resource": "*"})],
    }
    findings = run_checks(inventory)
    assert [f.severity for f in findings] == sorted(
        [f.severity for f in findings], reverse=True
    )
    assert findings[0].check_id == "IAM-001"
