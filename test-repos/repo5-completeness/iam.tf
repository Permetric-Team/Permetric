resource "aws_iam_role" "notaction" {
  name = "notaction-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "na_p" {
  name = "na-inline"
  role = aws_iam_role.notaction.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":["s3:GetObject"],"Resource":"*"}]}
POLICY
}
resource "aws_s3_bucket_policy" "cond_pub" {
  bucket = "cond-bucket"
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::cond-bucket/*","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}
POLICY
}
