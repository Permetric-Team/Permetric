# repo7: over-permissioned service accounts
resource "aws_iam_role" "data_pipeline" {
  name = "data-pipeline"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"glue.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "data_pipeline_p" {
  name = "data-pipeline-policy"
  role = aws_iam_role.data_pipeline.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"s3:*","Resource":"*"},
  {"Effect":"Allow","Action":"glue:*","Resource":"*"},
  {"Effect":"Allow","Action":"iam:PassRole","Resource":"*"},
  {"Effect":"Allow","Action":"lambda:*","Resource":"*"}
]}
POLICY
}

resource "aws_iam_user" "analyst" {
  name = "analyst-user"
}
resource "aws_iam_user_policy" "analyst_p" {
  name = "analyst-policy"
  user = aws_iam_user.analyst.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListAccessKeys","iam:DeleteAccessKey"],"Resource":"*"},
  {"Effect":"Allow","Action":"s3:*","Resource":"*"}
]}
POLICY
}

resource "aws_iam_role" "monitoring" {
  name = "monitoring-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "monitoring_p" {
  name = "monitoring-policy"
  role = aws_iam_role.monitoring.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"*","Resource":"*"}
]}
POLICY
}
