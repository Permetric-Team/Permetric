# 6) 공개 S3 (CONFIRMED S3-PUBLIC)
resource "aws_s3_bucket_policy" "pub" {
  bucket = "data-bucket"
  policy = <<POLICY
{ "Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::data-bucket/*"}]}
POLICY
}
