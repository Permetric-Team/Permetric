variable "aws_profile" {
  description = <<-EOT
    사용할 AWS CLI 프로필 이름. 개인 계정과 지원 계정을 섞어 쓰면 사고가 나므로
    기본 프로필에 의존하지 않고 **항상 명시**한다. 예: "haneum"
    (`aws configure --profile haneum` 으로 먼저 등록해 둘 것)
  EOT
  type        = string
}

variable "expected_account_id" {
  description = <<-EOT
    배포를 허용할 AWS 계정 ID(12자리). 여기 적힌 계정이 아니면 apply 가 즉시 실패한다.
    비용 지원 계정처럼 "여기에만 올려야 하는" 경우의 오배포 방지 장치.
    비워두면 검사하지 않는다.
  EOT
  type        = string
  default     = ""

  validation {
    condition     = var.expected_account_id == "" || can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "AWS 계정 ID는 12자리 숫자여야 한다."
  }
}

variable "region" {
  description = "배포 리전. 서울 권장 — GitHub·사용자 모두 국내."
  type        = string
  default     = "ap-northeast-2"
}

variable "environment" {
  description = "환경 태그."
  type        = string
  default     = "demo"
}

# ── 도메인 ────────────────────────────────────────────────────────────
variable "permetric_domain" {
  description = <<-EOT
    Permetric 이 서비스될 도메인(유료 도메인). 예: "permetric.app"
    Route 53 호스팅 영역을 새로 만들고, 등록기관에 NS 를 등록해야 한다.
  EOT
  type        = string
}

variable "flowdesk_domain" {
  description = <<-EOT
    Flowdesk 데모가 서비스될 도메인(무료 도메인). 예: "flowdesk.example"
    한글 도메인이면 **퓨니코드**(xn--...)로 적는다 — ACM 이 유니코드를 받지 않는다.
  EOT
  type        = string
}

# ── 접근 제어 ─────────────────────────────────────────────────────────
variable "admin_cidr" {
  description = <<-EOT
    SSH(22) 를 허용할 CIDR. 본인 공인 IP 만 열 것 — 예: "1.2.3.4/32".
    (콘솔 접속은 SSM Session Manager 로도 되므로, 배포 rsync 용으로만 쓴다.)
  EOT
  type        = string

  validation {
    condition     = var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr 을 0.0.0.0/0 으로 두지 말 것 — 본인 IP/32 로 좁힐 것."
  }
}

variable "ssh_public_key" {
  description = "EC2 접속용 공개키(ssh-ed25519 ...). 비우면 SSM 으로만 접속."
  type        = string
  default     = ""
}

# ── 인스턴스 ──────────────────────────────────────────────────────────
variable "instance_type" {
  description = <<-EOT
    Node(API) + Python(분석 엔진) + 상주 RAG 워커가 함께 돈다.
    t3.small(2GB)은 빠듯하므로 t3.medium(4GB) 을 기본값으로 둔다.
  EOT
  type        = string
  default     = "t3.medium"
}

variable "root_volume_gb" {
  description = "루트 EBS 크기(GB). 레포 클론 + SQLite + 로그."
  type        = number
  default     = 30
}

variable "node_major" {
  description = "설치할 Node 메이저 버전. `node:sqlite` 때문에 22 이상이어야 한다."
  type        = string
  default     = "22"
}

# ── 앱 설정 ───────────────────────────────────────────────────────────
variable "github_app_slug" {
  description = "GitHub App 슬러그. 설치 URL 생성에 쓰인다."
  type        = string
  default     = "your-github-app-slug"
}

variable "github_app_id" {
  description = "GitHub App ID (숫자). 비밀이 아니다."
  type        = string
}

variable "github_oauth_client_id" {
  description = "GitHub App Client ID (YOUR_GITHUB_APP_CLIENT_ID). 비밀이 아니다."
  type        = string
}

variable "llm_model" {
  description = "RAG 설명 생성에 쓸 모델. 비우면 결정론 경로로만 답한다."
  type        = string
  default     = "gemini/gemini-3.5-flash"
}

variable "certbot_email" {
  description = "Let's Encrypt 만료 알림 메일."
  type        = string
}

# ── 비용 가드 ─────────────────────────────────────────────────────────
variable "monthly_budget_krw" {
  description = "월 예산(원). 이 금액의 80%/100% 에서 알림 메일이 간다."
  type        = number
  default     = 60000
}

variable "budget_alert_email" {
  description = "예산 초과 알림을 받을 메일."
  type        = string
}

variable "usd_krw" {
  description = "예산을 USD 로 환산할 때 쓰는 환율(AWS Budgets 는 USD 기준)."
  type        = number
  default     = 1400
}
