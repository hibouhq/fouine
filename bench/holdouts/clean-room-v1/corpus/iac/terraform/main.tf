resource "aws_sqs_queue" "bad" {
  sqs_managed_sse_enabled = false
}

resource "azurerm_storage_account" "bad" {
  allow_nested_items_to_be_public = true
}

resource "google_sql_database_instance" "bad" {
  settings {
    ip_configuration {
      ipv4_enabled = true
    }
  }
}
