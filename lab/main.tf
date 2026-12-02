# ---------------------------------------------------------------------------
# INTENTIONALLY VULNERABLE LAB - for testing cspscan only.
#
# Use a throwaway / sandbox AWS account, never a production one.
# Run `terraform destroy` as soon as you are done.
# Cost: effectively pennies (one empty bucket, one 1 GiB volume) if destroyed promptly.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    random = { source = "hashicorp/random", version = "~> 3.0" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

provider "aws" {
  region = var.region
}

resource "random_id" "suffix" {
  byte_length = 4
}

# --- S3: Block Public Access off + public-read policy (expect S3-001, S3-002, S3-003)
# The bucket stays EMPTY. Do not upload anything to it.
resource "aws_s3_bucket" "lab" {
  bucket        = "cspscan-lab-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "lab" {
  bucket                  = aws_s3_bucket.lab.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "lab" {
  bucket     = aws_s3_bucket.lab.id
  depends_on = [aws_s3_bucket_public_access_block.lab]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.lab.arn}/*"
    }]
  })
}

# --- EC2 security group: SSH and RDP open to the world (expect SG-001 x2)
# Uses the default VPC. No instance is launched, so nothing is actually exposed.
resource "aws_security_group" "lab_open" {
  name        = "cspscan-lab-open-admin-ports"
  description = "Intentionally open SG for scanner testing"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# --- IAM: admin-everything policy, attached to nothing (expect IAM-001)
resource "aws_iam_policy" "lab_admin" {
  name = "cspscan-lab-admin-everything"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# --- EBS: unencrypted volume (expect EBS-001)
data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_ebs_volume" "lab_unencrypted" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  encrypted         = false
}

output "expected_findings" {
  value = "S3-001, S3-002, S3-003, SG-001 (x2), IAM-001, EBS-001"
}
