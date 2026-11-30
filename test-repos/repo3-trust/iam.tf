resource "aws_iam_role" "public_trust" {
  name = "public-trust"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "pt_p" {
  name = "pt-inline"
  role = aws_iam_role.public_trust.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::x/*"}]}
POLICY
}
resource "aws_iam_user" "esc" { name = "esc-user" }
resource "aws_iam_user_policy" "esc_p" {
  name = "esc-inline"
  user = aws_iam_user.esc.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:AttachUserPolicy","iam:PutUserPolicy"],"Resource":"*"}]}
POLICY
}
resource "aws_iam_role" "passonly" {
  name = "passonly"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "passonly_p" {
  name = "passonly-inline"
  role = aws_iam_role.passonly.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"arn:aws:iam::111:role/specific"}]}
POLICY
}
