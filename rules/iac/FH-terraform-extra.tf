resource "aws_db_instance" "bad_rds" {
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_ebs_volume" "bad_ebs" {
  encrypted = false
}

resource "aws_kms_key" "bad_kms" {
  enable_key_rotation = false
}

resource "aws_instance" "bad_ec2" {
  http_tokens = "optional"
}

resource "aws_s3_bucket_public_access_block" "bad_s3" {
  block_public_acls = false
}

resource "google_storage_bucket_iam_member" "bad_gcs" {
  member = "allUsers"
}

resource "azurerm_storage_account" "bad_az" {
  min_tls_version = "TLS1_0"
}

resource "google_compute_firewall" "bad_fw" {
  source_ranges = ["0.0.0.0/0"]
}
