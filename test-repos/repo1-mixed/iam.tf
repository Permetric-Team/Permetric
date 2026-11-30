# 1) 전체 관리자 (CONFIRMED ADMIN-WILDCARD)
#    신뢰정책이 lowpriv 역할을 허용한다 — 4)의 위임 경로가 실제로 성립하는 조건.
resource "aws_iam_role" "admin" {
  name = "admin-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com","AWS":"${aws_iam_role.lowpriv.arn}"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "admin_p" {
  name = "admin-inline"
  role = aws_iam_role.admin.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}] }
POLICY
}

# 2) PassRole + Lambda 생성 (CONFIRMED PRIVESC-PASSROLE)
resource "aws_iam_role" "deployer" {
  name = "deployer"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "deployer_p" {
  name = "deployer-inline"
  role = aws_iam_role.deployer.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},
  {"Effect":"Allow","Action":["lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"}
]}
POLICY
}

# 3) 자격증명 탈취 (CONFIRMED CRED-THEFT)
resource "aws_iam_user" "ci" { name = "ci-user" }
resource "aws_iam_user_policy" "ci_p" {
  name = "ci-inline"
  user = aws_iam_user.ci.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey"],"Resource":"*"}]}
POLICY
}

# 4) 저권한이 admin 역할 위임 (CONFIRMED REACH-ASSUME-ADMIN)
resource "aws_iam_role" "lowpriv" {
  name = "lowpriv"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "lowpriv_p" {
  name = "lowpriv-inline"
  role = aws_iam_role.lowpriv.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole"],"Resource":"*"}]}
POLICY
}

# 5) 조건부 관리자 → POTENTIAL (완전성)
resource "aws_iam_role" "cond" {
  name = "cond-admin"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "cond_p" {
  name = "cond-inline"
  role = aws_iam_role.cond.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}
POLICY
}
