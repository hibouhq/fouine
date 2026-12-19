variable "region" {
  # ruleid: H-TF-013
  type = "string"
}
variable "active" {
  # ruleid: H-TF-013
  type = "bool"
}
variable "name" {
  # ok: H-TF-013
  type = string
}
variable "size" {
  # ok: H-TF-013
  type = number
}
module "bad_one" {
  source = "./fixture"
  count = 1
  # ruleid: H-TF-014
  for_each = {}
}
module "bad_two" {
  source = "./fixture"
  # ruleid: H-TF-014
  for_each = toset(["x"])
  count = 0
}
module "by_index" {
  source = "./fixture"
  # ok: H-TF-014
  count = 1
}
module "by_key" {
  source = "./fixture"
  # ok: H-TF-014
  for_each = {}
}
output "label" {
  # ruleid: H-TF-015
  value = "${var.name}"
}
output "site" {
  # ruleid: H-TF-015
  value = "${var.region}"
}
output "joined" {
  # ok: H-TF-015
  value = "site-${var.region}"
}
output "direct" {
  # ok: H-TF-015
  value = var.name
}
