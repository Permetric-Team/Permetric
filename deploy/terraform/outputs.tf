output "permetric_url" {
  description = "Permetric 접속 주소."
  value       = "https://${var.permetric_domain}"
}

output "flowdesk_url" {
  description = "Flowdesk 데모 접속 주소."
  value       = "https://${var.flowdesk_domain}"
}

output "permetric_ip" {
  description = "EC2 고정 IP. rsync·SSH 대상."
  value       = aws_eip.permetric.public_ip
}

output "permetric_nameservers" {
  description = <<-EOT
    유료 도메인 등록기관에 넣을 네임서버 4개.
    이걸 등록하기 전까지는 HTTPS 인증서 발급도, 접속도 되지 않는다.
  EOT
  value       = aws_route53_zone.permetric.name_servers
}

output "flowdesk_nameservers" {
  description = "무료 도메인 등록기관에 넣을 네임서버 4개."
  value       = aws_route53_zone.flowdesk.name_servers
}

output "flowdesk_bucket" {
  description = "Flowdesk 정적 파일을 올릴 S3 버킷."
  value       = aws_s3_bucket.flowdesk.bucket
}

output "flowdesk_distribution_id" {
  description = "CloudFront 배포 ID. 파일 교체 후 캐시 무효화에 쓴다."
  value       = aws_cloudfront_distribution.flowdesk.id
}

output "secret_parameter_names" {
  description = "실제 값을 CLI 로 넣어야 하는 SSM 파라미터 목록(README 3단계)."
  value       = values(local.secret_names)
}

output "ssm_session_command" {
  description = "SSH 없이 인스턴스에 접속하는 명령."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.permetric.id}"
}
