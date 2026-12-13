# Simulated AWS infrastructure for security assessment.
# This configuration is intentionally insecure.
# It is for static analysis only and will NOT be deployed.

provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "insecure_storage" {
  bucket = "cloud-security-lab-insecure-storage-2026"
}

resource "aws_s3_bucket_public_access_block" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_server_side_encryption_configuration" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
