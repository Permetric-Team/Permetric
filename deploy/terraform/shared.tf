/**
 * 공용 — 네트워크 · 시크릿 · 예산 가드
 *
 * VPC 는 새로 만들지 않고 기본 VPC 를 쓴다. 시연 규모에 NAT·프라이빗 서브넷은
 * 비용만 늘리고 얻는 게 없다(NAT 하나가 인스턴스보다 비싸다).
 */

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

data "aws_caller_identity" "current" {}

# ── 보안 그룹 ─────────────────────────────────────────────────────────
resource "aws_security_group" "permetric" {
  name        = "permetric-web"
  description = "Permetric web server — HTTP/HTTPS public, SSH admin only"
  vpc_id      = data.aws_vpc.default.id

  tags = { Name = "permetric-web" }
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.permetric.id
  description       = "HTTP — certbot 갱신 및 HTTPS 리다이렉트용"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.permetric.id
  description       = "HTTPS"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "ssh_admin" {
  security_group_id = aws_security_group.permetric.id
  description       = "SSH — 관리자 IP 만. 배포 rsync 용."
  cidr_ipv4         = var.admin_cidr
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.permetric.id
  description       = "GitHub API · Let's Encrypt · LLM 호출"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

/**
 * ── 시크릿 ───────────────────────────────────────────────────────────
 *
 * 값은 **Terraform 이 관리하지 않는다.** 여기서는 빈 파라미터만 만들고,
 * 실제 값은 배포자가 CLI 로 넣는다(README 3단계). state 파일에 평문 비밀이
 * 남지 않게 하려는 것 — GitHub App 개인키가 tfstate 에 들어가면 곤란하다.
 */
locals {
  secret_names = {
    session_secret     = "/permetric/SESSION_SECRET"
    oauth_client_secret = "/permetric/GITHUB_OAUTH_CLIENT_SECRET"
    app_private_key    = "/permetric/GITHUB_APP_PRIVATE_KEY"
    gemini_api_key     = "/permetric/GEMINI_API_KEY"
  }
}

resource "aws_ssm_parameter" "secret" {
  for_each = local.secret_names

  name        = each.value
  description = "Permetric secret — 값은 AWS CLI 로 주입한다(terraform 관리 대상 아님)"
  type        = "SecureString"
  value       = "PLACEHOLDER_SET_ME_VIA_CLI"

  lifecycle {
    # 배포자가 CLI 로 넣은 진짜 값을 terraform apply 가 되돌리지 않게 한다.
    ignore_changes = [value]
  }
}

# ── 예산 알림 ─────────────────────────────────────────────────────────
resource "aws_budgets_budget" "monthly" {
  name         = "permetric-monthly"
  budget_type  = "COST"
  limit_amount = tostring(ceil(var.monthly_budget_krw / var.usd_krw))
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.budget_alert_email]
    }
  }
}

/**
 * 오배포 방지 가드.
 *
 * 계정이 여러 개일 때(개인 / 비용지원) 프로필을 잘못 잡으면 엉뚱한 계정에
 * 리소스가 생긴다. 지우는 것도 일이고, 지원 계정 크레딧을 개인 계정에서
 * 태우는 사고도 난다. `expected_account_id` 를 채워두면 여기서 먼저 멈춘다.
 */
resource "terraform_data" "account_guard" {
  input = data.aws_caller_identity.current.account_id

  lifecycle {
    precondition {
      condition = (
        var.expected_account_id == "" ||
        data.aws_caller_identity.current.account_id == var.expected_account_id
      )
      error_message = join("", [
        "배포 대상 계정이 다릅니다. ",
        "예상=", var.expected_account_id,
        " / 실제=", data.aws_caller_identity.current.account_id,
        " (profile=", var.aws_profile, "). ",
        "terraform.tfvars 의 aws_profile 을 확인하세요.",
      ])
    }
  }
}
