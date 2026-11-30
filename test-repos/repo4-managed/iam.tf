resource "aws_iam_policy" "admin_managed" {
  name = "admin-managed"
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
POLICY
}
resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy_attachment" "worker_admin" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.admin_managed.arn
}
