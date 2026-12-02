"""AWS data collection (the only module that talks to AWS).

Each collector returns plain dicts shaped for checks.py. Permission errors on
a single service are recorded as warnings so one missing permission doesn't
abort the whole scan. The scanner only ever calls read-only List/Get/Describe APIs.
"""

from __future__ import annotations

from typing import Callable

import boto3
from botocore.exceptions import ClientError

PUBLIC_GROUP_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def collect_s3(session: boto3.Session) -> list[dict]:
    s3 = session.client("s3")
    buckets = []
    for item in s3.list_buckets().get("Buckets", []):
        name = item["Name"]

        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if _code(exc) != "NoSuchPublicAccessBlockConfiguration":
                raise
            pab = None

        try:
            policy_public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError as exc:
            if _code(exc) != "NoSuchBucketPolicy":
                raise
            policy_public = False

        acl = s3.get_bucket_acl(Bucket=name)
        acl_public = any(
            grant.get("Grantee", {}).get("URI") in PUBLIC_GROUP_URIS for grant in acl.get("Grants", [])
        )

        versioning = s3.get_bucket_versioning(Bucket=name).get("Status")

        buckets.append(
            {
                "name": name,
                "public_access_block": pab,
                "policy_is_public": policy_public,
                "acl_is_public": acl_public,
                "versioning": versioning,
            }
        )
    return buckets


def collect_security_groups(session: boto3.Session) -> list[dict]:
    ec2 = session.client("ec2")
    groups = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            rules = []
            for perm in sg.get("IpPermissions", []):
                rules.append(
                    {
                        "protocol": perm.get("IpProtocol"),
                        "from_port": perm.get("FromPort"),
                        "to_port": perm.get("ToPort"),
                        "cidrs": [r["CidrIp"] for r in perm.get("IpRanges", [])],
                        "ipv6_cidrs": [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])],
                    }
                )
            groups.append({"id": sg["GroupId"], "name": sg.get("GroupName", ""), "rules": rules})
    return groups


def collect_ebs_volumes(session: boto3.Session) -> list[dict]:
    ec2 = session.client("ec2")
    volumes = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            volumes.append({"id": vol["VolumeId"], "encrypted": vol.get("Encrypted", False)})
    return volumes


def collect_root_summary(session: boto3.Session) -> dict:
    return session.client("iam").get_account_summary()["SummaryMap"]


def collect_iam_users(session: boto3.Session) -> list[dict]:
    iam = session.client("iam")
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                has_password = True
            except ClientError as exc:
                if _code(exc) != "NoSuchEntity":
                    raise
                has_password = False
            mfa = bool(iam.list_mfa_devices(UserName=name)["MFADevices"])
            users.append({"name": name, "has_console_password": has_password, "mfa_enabled": mfa})
    return users


def collect_iam_policies(session: boto3.Session) -> list[dict]:
    """Customer-managed policies only; AWS-managed policies are out of scope."""
    iam = session.client("iam")
    policies = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local", OnlyAttached=False):
        for pol in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
            )["PolicyVersion"]
            policies.append({"name": pol["PolicyName"], "document": version["Document"]})
    return policies


_COLLECTORS: list[tuple[str, str, Callable]] = [
    ("root_summary", "IAM account summary", collect_root_summary),
    ("iam_users", "IAM users", collect_iam_users),
    ("iam_policies", "IAM policies", collect_iam_policies),
    ("s3_buckets", "S3 buckets", collect_s3),
    ("security_groups", "EC2 security groups", collect_security_groups),
    ("ebs_volumes", "EBS volumes", collect_ebs_volumes),
]


def collect_all(profile: str | None = None, region: str | None = None) -> tuple[dict, list[str]]:
    """Return (inventory, warnings). Raises botocore NoCredentialsError if no credentials."""
    session = boto3.Session(profile_name=profile, region_name=region)
    inventory: dict = {}
    warnings: list[str] = []
    for key, label, func in _COLLECTORS:
        try:
            inventory[key] = func(session)
        except ClientError as exc:
            inventory[key] = {} if key == "root_summary" else []
            warnings.append(f"Skipped {label}: {_code(exc) or exc}")
    return inventory, warnings
