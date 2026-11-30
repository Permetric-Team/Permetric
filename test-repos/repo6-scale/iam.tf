# 규모/가독성 테스트 — 8 역할 + 공유 정책 + assume 체인
resource "aws_iam_policy" "shared_admin" {
  name = "shared-admin"
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}
POLICY
}
resource "aws_iam_role" "svc1" {
  name = "svc1"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "svc1_p" {
  name = "svc1-p"
  role = aws_iam_role.svc1.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b1/*"}]}
POLICY
}
resource "aws_iam_role" "svc2" {
  name = "svc2"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "svc2_p" {
  name = "svc2-p"
  role = aws_iam_role.svc2.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b2/*"}]}
POLICY
}
resource "aws_iam_role" "svc3" {
  name = "svc3"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "svc3_p" {
  name = "svc3-p"
  role = aws_iam_role.svc3.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::b3/*"}]}
POLICY
}
resource "aws_iam_role" "ops" {
  name = "ops"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy_attachment" "ops_a" {
  role = aws_iam_role.ops.name
  policy_arn = aws_iam_policy.shared_admin.arn
}
resource "aws_iam_role" "jump" {
  name = "jump"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "jump_p" {
  name = "jump-p"
  role = aws_iam_role.jump.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole"],"Resource":"*"}]}
POLICY
}