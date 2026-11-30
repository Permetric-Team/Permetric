# data-engineer 역할: s3 전체 + iam 자격증명 생성(위험) 권한 부여.
# CloudTrail 로그에서 s3는 사용, iam은 미사용 → "미사용 위험권한(iam) 제거 권장"이 목표.
resource "aws_iam_role" "data_engineer" {
  name = "data-engineer"
  assume_role_policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"glue.amazonaws.com"}}]}
POLICY
}

resource "aws_iam_role_policy" "data_eng_access" {
  name = "data-access"
  role = aws_iam_role.data_engineer.id
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":["s3:*"],"Resource":"*"},
  {"Effect":"Allow","Action":["iam:CreateAccessKey","iam:CreateLoginProfile"],"Resource":"*"}
]}
POLICY
}
