resource "aws_iam_role" "app" {
  name = "app-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "app_p" {
  name = "app-least-priv"
  role = aws_iam_role.app.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::app-data/*"},
  {"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:Query"],"Resource":"arn:aws:dynamodb:*:*:table/app"}
]}
POLICY
}
