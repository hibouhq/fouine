resource "aws_sqs_queue" "safe" {
  sqs_managed_sse_enabled = true
}

resource "azurerm_storage_account" "safe" {
  allow_nested_items_to_be_public = false
}

resource "google_sql_database_instance" "safe" {
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}
