
# Simulated AWS infrastructure for security assessment.
# This configuration contains security improvements.
# Static analysis only. DO NOT DEPLOY.

provider "aws" {
  region = "ap-south-1"
}

# --------------------------------------------------
# 1. Main S3 bucket
# --------------------------------------------------

resource "aws_s3_bucket" "insecure_storage" {
  bucket = "cloud-security-lab-insecure-storage-2026"
}

# --------------------------------------------------
# 2. Block public access
# --------------------------------------------------

resource "aws_s3_bucket_public_access_block" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --------------------------------------------------
# 3. Enable bucket versioning
# --------------------------------------------------

resource "aws_s3_bucket_versioning" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  versioning_configuration {
    status = "Enabled"
  }
}

# --------------------------------------------------
# 4. Create customer-managed KMS key
# --------------------------------------------------

resource "aws_kms_key" "s3_encryption" {
  description             = "Customer-managed key for S3 encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# --------------------------------------------------
# 5. Configure S3 encryption using the KMS key
# --------------------------------------------------

resource "aws_s3_bucket_server_side_encryption_configuration" "insecure_storage" {
  bucket = aws_s3_bucket.insecure_storage.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm      = "aws:kms"
      kms_master_key_id  = aws_kms_key.s3_encryption.arn
    }
  }
}

# --------------------------------------------------
# 6. Create a separate logging destination bucket
# --------------------------------------------------

resource "aws_s3_bucket" "logging" {
  bucket = "cloud-security-lab-access-logs-2026"
}

# --------------------------------------------------
# 7. Configure access logging for the main bucket
# --------------------------------------------------

resource "aws_s3_bucket_logging" "insecure_storage" {
  bucket        = aws_s3_bucket.insecure_storage.id
  target_bucket = aws_s3_bucket.logging.id
  target_prefix = "s3-access-logs/"
}

