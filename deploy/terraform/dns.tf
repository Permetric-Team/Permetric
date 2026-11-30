/**
 * DNS — 두 도메인 모두 Route 53 에 호스팅 영역을 만든다.
 *
 * 도메인은 **다른 곳에서 구입/등록**하고, 그 등록기관에서 네임서버(NS)만
 * 여기로 넘긴다. `terraform output nameservers` 로 나오는 4개를 등록기관
 * 관리화면에 넣으면 된다. (무료 한글 도메인도 NS 위임을 지원한다.)
 */

# ── Permetric (유료 도메인) ──────────────────────────────────────────
resource "aws_route53_zone" "permetric" {
  name    = var.permetric_domain
  comment = "Permetric — 분석 플랫폼"
}

resource "aws_route53_record" "permetric_apex" {
  zone_id = aws_route53_zone.permetric.zone_id
  name    = var.permetric_domain
  type    = "A"
  ttl     = 60 # 시연 중 IP 교체가 빨리 반영되게 짧게
  records = [aws_eip.permetric.public_ip]
}

# www 로 들어와도 같은 곳으로. (GitHub OAuth 콜백은 apex 하나만 등록한다)
resource "aws_route53_record" "permetric_www" {
  zone_id = aws_route53_zone.permetric.zone_id
  name    = "www.${var.permetric_domain}"
  type    = "CNAME"
  ttl     = 300
  records = [var.permetric_domain]
}

# ── Flowdesk (무료 도메인) ───────────────────────────────────────────
resource "aws_route53_zone" "flowdesk" {
  name    = var.flowdesk_domain
  comment = "Flowdesk — 시연 시나리오용 가상 SaaS"
}

resource "aws_route53_record" "flowdesk_apex" {
  zone_id = aws_route53_zone.flowdesk.zone_id
  name    = var.flowdesk_domain
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.flowdesk.domain_name
    zone_id                = aws_cloudfront_distribution.flowdesk.hosted_zone_id
    evaluate_target_health = false
  }
}
