resource "aws_ecr_repository" "app" {
  name                 = "app"
  image_tag_mutability = "MUTABLE"
}

resource "aws_dynamodb_table" "sessions" {
  name = "sessions"
  server_side_encryption {
    enabled = false
  }
}

resource "azurerm_postgresql_server" "db" {
  name                    = "db"
  ssl_enforcement_enabled = false
}
