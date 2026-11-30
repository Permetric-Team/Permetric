# 그룹 멤버십으로 admin 상속
resource "aws_iam_user" "dev" { name = "dev" }
resource "aws_iam_group" "admins" { name = "admins" }
resource "aws_iam_group_policy_attachment" "ga" {
  group      = aws_iam_group.admins.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
resource "aws_iam_user_group_membership" "m" {
  user   = aws_iam_user.dev.name
  groups = [aws_iam_group.admins.name]
}
# role 인라인 관리형
resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
  managed_policy_arns = ["arn:aws:iam::aws:policy/IAMFullAccess"]
}
