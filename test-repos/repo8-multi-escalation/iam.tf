# repo8: multiple escalation paths
resource "aws_iam_role" "super_admin" {
  name = "super-admin"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "super_admin_p" {
  name = "super-admin-policy"
  role = aws_iam_role.super_admin.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
POLICY
}

resource "aws_iam_role" "dev_ops" {
  name = "dev-ops"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "dev_ops_p" {
  name = "dev-ops-policy"
  role = aws_iam_role.dev_ops.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"},
  {"Effect":"Allow","Action":"iam:PutRolePolicy","Resource":"*"},
  {"Effect":"Allow","Action":["ec2:*","lambda:*"],"Resource":"*"}
]}
POLICY
}

resource "aws_iam_user" "intern" {
  name = "intern-user"
}
resource "aws_iam_user_policy" "intern_p" {
  name = "intern-policy"
  user = aws_iam_user.intern.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"},
  {"Effect":"Allow","Action":"iam:CreateLoginProfile","Resource":"*"}
]}
POLICY
}

resource "aws_iam_role" "ci_runner" {
  name = "ci-runner"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "ci_runner_p" {
  name = "ci-runner-policy"
  role = aws_iam_role.ci_runner.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["iam:PassRole","iam:AttachRolePolicy"],"Resource":"*"},
  {"Effect":"Allow","Action":"lambda:CreateFunction","Resource":"*"},
  {"Effect":"Allow","Action":"lambda:InvokeFunction","Resource":"*"}
]}
POLICY
}
