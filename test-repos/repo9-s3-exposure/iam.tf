# repo9: S3 public exposure + credential misuse
resource "aws_s3_bucket_policy" "public_data" {
  bucket = aws_s3_bucket.data.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-data-bucket/*"}
]}
POLICY
}

resource "aws_s3_bucket_policy" "logs_public" {
  bucket = aws_s3_bucket.logs.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::logs-bucket","arn:aws:s3:::logs-bucket/*"]}
]}
POLICY
}

resource "aws_s3_bucket_policy" "backups_open" {
  bucket = aws_s3_bucket.backups.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::backup-bucket/*"}
]}
POLICY
}

resource "aws_iam_user" "backup_agent" {
  name = "backup-agent"
}
resource "aws_iam_user_policy" "backup_agent_p" {
  name = "backup-agent-policy"
  user = aws_iam_user.backup_agent.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["iam:CreateAccessKey","iam:UpdateAccessKey"],"Resource":"*"},
  {"Effect":"Allow","Action":"s3:*","Resource":"*"}
]}
POLICY
}
