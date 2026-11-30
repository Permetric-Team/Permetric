/**
 * Flowdesk 데모 — S3(비공개) + CloudFront + ACM.
 *
 * 정적 사이트라 서버가 필요 없다. 무료 도메인을 쓰더라도 CloudFront + ACM 조합이면
 * 인증서가 공짜라 HTTPS 자물쇠가 정상으로 뜬다 — 시연영상에서 "주의 요함" 경고가
 * 뜨는 것만은 피해야 한다.
 *
 * 버킷은 퍼블릭으로 열지 않는다. OAC(Origin Access Control)로 CloudFront 만 읽는다.
 */

resource "aws_s3_bucket" "flowdesk" {
  bucket        = "flowdesk-demo-${data.aws_caller_identity.current.account_id}"
  force_destroy = true # 시연용 — destroy 시 오브젝트까지 정리
}

resource "aws_s3_bucket_public_access_block" "flowdesk" {
  bucket                  = aws_s3_bucket.flowdesk.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "flowdesk" {
  bucket = aws_s3_bucket.flowdesk.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_cloudfront_origin_access_control" "flowdesk" {
  name                              = "flowdesk-oac"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

data "aws_iam_policy_document" "flowdesk_bucket" {
  statement {
    sid     = "AllowCloudFrontRead"
    actions = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.flowdesk.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.flowdesk.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "flowdesk" {
  bucket = aws_s3_bucket.flowdesk.id
  policy = data.aws_iam_policy_document.flowdesk_bucket.json
}

# ── 인증서 (반드시 us-east-1) ────────────────────────────────────────
resource "aws_acm_certificate" "flowdesk" {
  provider          = aws.us_east_1
  domain_name       = var.flowdesk_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "flowdesk_cert_validation" {
  for_each = {
    for dvo in aws_acm_certificate.flowdesk.domain_validation_options :
    dvo.domain_name => {
      name   = dvo.resource_record_name
      record = dvo.resource_record_value
      type   = dvo.resource_record_type
    }
  }

  zone_id         = aws_route53_zone.flowdesk.zone_id
  name            = each.value.name
  type            = each.value.type
  records         = [each.value.record]
  ttl             = 60
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "flowdesk" {
  provider                = aws.us_east_1
  certificate_arn         = aws_acm_certificate.flowdesk.arn
  validation_record_fqdns = [for r in aws_route53_record.flowdesk_cert_validation : r.fqdn]
}

# ── 배포 ──────────────────────────────────────────────────────────────
resource "aws_cloudfront_distribution" "flowdesk" {
  enabled             = true
  default_root_object = "index.html"
  aliases             = [var.flowdesk_domain]
  comment             = "Flowdesk demo (static)"
  price_class         = "PriceClass_200" # 아시아 포함, 남미·아프리카 제외 — 비용 절감

  origin {
    domain_name              = aws_s3_bucket.flowdesk.bucket_regional_domain_name
    origin_id                = "flowdesk-s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.flowdesk.id
  }

  default_cache_behavior {
    target_origin_id       = "flowdesk-s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD", "OPTIONS"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true

    # AWS 관리형: CachingOptimized
    cache_policy_id = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }

  # 정적 SPA 가 아니라 단일 index.html 이지만, 해시 라우팅(#dashboard) 이므로
  # 404 를 index.html 로 돌려 링크 직접 진입도 살려 둔다.
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.flowdesk.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
