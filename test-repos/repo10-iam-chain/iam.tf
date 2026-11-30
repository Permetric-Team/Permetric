# repo10: IAM chain escalation with trust
resource "aws_iam_role" "god_mode" {
  name = "god-mode-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "god_mode_p" {
  name = "god-mode-policy"
  role = aws_iam_role.god_mode.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
POLICY
}

resource "aws_iam_role" "jump_box" {
  name = "jump-box"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "jump_box_p" {
  name = "jump-box-policy"
  role = aws_iam_role.jump_box.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"},
  {"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}
]}
POLICY
}

resource "aws_iam_role" "worker" {
  name = "worker-role"
  assume_role_policy = <<TRUST
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}] }
TRUST
}
resource "aws_iam_role_policy" "worker_p" {
  name = "worker-policy"
  role = aws_iam_role.worker.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["iam:PutUserPolicy","iam:AttachUserPolicy"],"Resource":"*"},
  {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}
]}
POLICY
}

resource "aws_iam_user" "readonly" {
  name = "readonly-user"
}
resource "aws_iam_user_policy" "readonly_p" {
  name = "readonly-policy"
  user = aws_iam_user.readonly.id
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/env":"prod"}}}
]}
POLICY
}
