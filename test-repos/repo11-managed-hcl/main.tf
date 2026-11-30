# 관리형 정책 부착(해석 대상)
resource "aws_iam_role" "admin_managed" {
  name = "admin-managed"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
}
resource "aws_iam_role_policy_attachment" "admin_attach" {
  role       = aws_iam_role.admin_managed.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# 알 수 없는 관리형 정책(미해결로 남아야 함)
resource "aws_iam_role" "unknown_managed" {
  name = "unknown-managed"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
}
resource "aws_iam_role_policy_attachment" "unknown_attach" {
  role       = aws_iam_role.unknown_managed.name
  policy_arn = "arn:aws:iam::aws:policy/SomeVendorUnknownPolicy"
}

# jsonencode 리터럴(평가 대상) — PassRole + 서비스 생성
resource "aws_iam_role" "je_role" {
  name = "je-role"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
}
resource "aws_iam_role_policy" "je_inline" {
  name = "je-inline"
  role = aws_iam_role.je_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PassRole", "lambda:CreateFunction"]
      Resource = "*"
    }]
  })
}

# aws_iam_policy_document(평가 대상) — 자격증명 탈취
data "aws_iam_policy_document" "cred" {
  statement {
    effect    = "Allow"
    actions   = ["iam:CreateAccessKey"]
    resources = ["*"]
  }
}
resource "aws_iam_role" "doc_role" {
  name = "doc-role"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
}
resource "aws_iam_role_policy" "doc_inline" {
  name   = "doc-inline"
  role   = aws_iam_role.doc_role.id
  policy = data.aws_iam_policy_document.cred.json
}

# 변수 포함 jsonencode(미해결로 남아야 함 — 판정 금지)
resource "aws_iam_role" "var_role" {
  name = "var-role"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
TRUST
}
resource "aws_iam_role_policy" "var_inline" {
  name = "var-inline"
  role = aws_iam_role.var_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = var.dangerous_actions
      Resource = "*"
    }]
  })
}
