resource "aws_s3_bucket" "b" {
  bucket = "test-bucket"
}

resource "aws_iam_role" "r" {
  name = "test-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

# jsonencode 안에 리소스 참조(aws_s3_bucket.b.arn)가 섞인 정책 — Allow * 는 그대로 있음
resource "aws_iam_role_policy" "p2" {
  name = "p2"
  role = aws_iam_role.r.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "*", Resource = "*" },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "${aws_s3_bucket.b.arn}/*" }
    ]
  })
}
