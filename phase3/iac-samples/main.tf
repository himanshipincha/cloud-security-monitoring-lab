# Simulated AWS infrastructure for security assessment.
# This configuration contains security improvements.
# Static analysis only. Do NOT deploy.

provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "insecure_storage" {
  bucket = "cloud-security-lab-insecure-storage-2026"
}

resource "aws_s3_bucket_public_access_block" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}
