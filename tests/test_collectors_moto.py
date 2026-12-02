"""Integration tests against a mocked AWS (moto). Skipped if moto/boto3 aren't installed."""

import pytest

pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

import boto3  # noqa: E402

from cspscan.checks import run_checks  # noqa: E402
from cspscan.collectors import collect_all  # noqa: E402


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@moto.mock_aws
def test_scanner_finds_planted_misconfigurations():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="cspscan-test-bucket")

    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="open-ssh", Description="test")
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=False)

    import json

    boto3.client("iam").create_policy(
        PolicyName="admin-everything",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        ),
    )

    inventory, warnings = collect_all(region="us-east-1")
    found = {f.check_id for f in run_checks(inventory)}

    assert {"S3-001", "SG-001", "EBS-001", "IAM-001"} <= found
