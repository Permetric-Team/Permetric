/**
 * Permetric — EC2 한 대에 Nginx + NestJS(API) + Python(분석 엔진).
 *
 * ALB·CloudFront 를 API 앞에 두지 않는다. 분석 진행률이 SSE(text/event-stream)
 * 로 흐르는데, 이 앞단들이 응답을 버퍼링하면 진행바가 멈춘 것처럼 보인다.
 * Nginx 에서 `proxy_buffering off` 로 직접 종단한다.
 */

data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# ── 인스턴스 역할: SSM 접속 + 시크릿 읽기 ────────────────────────────
resource "aws_iam_role" "permetric" {
  name = "permetric-ec2"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# 키 없이 콘솔 접속(Session Manager). 22번을 열어두지 않아도 들어갈 수 있다.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.permetric.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "read_secrets" {
  name = "permetric-read-secrets"
  role = aws_iam_role.permetric.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["ssm:GetParameter", "ssm:GetParameters"]
      Resource = [
        for name in values(local.secret_names) :
        "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter${name}"
      ]
      }, {
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "ssm.${var.region}.amazonaws.com" }
      }
    }]
  })
}

resource "aws_iam_instance_profile" "permetric" {
  name = "permetric-ec2"
  role = aws_iam_role.permetric.name
}

# ── 키페어(선택) ──────────────────────────────────────────────────────
resource "aws_key_pair" "admin" {
  count      = var.ssh_public_key == "" ? 0 : 1
  key_name   = "permetric-admin"
  public_key = var.ssh_public_key
}

# ── 고정 IP — DNS A 레코드가 재부팅에도 안 깨지게 ────────────────────
resource "aws_eip" "permetric" {
  domain = "vpc"
  tags   = { Name = "permetric" }
}

resource "aws_eip_association" "permetric" {
  instance_id   = aws_instance.permetric.id
  allocation_id = aws_eip.permetric.id
}

# ── 인스턴스 ──────────────────────────────────────────────────────────
resource "aws_instance" "permetric" {
  ami                    = data.aws_ssm_parameter.al2023_ami.value
  instance_type          = var.instance_type
  subnet_id              = data.aws_subnets.default.ids[0]
  vpc_security_group_ids = [aws_security_group.permetric.id]
  iam_instance_profile   = aws_iam_instance_profile.permetric.name
  key_name               = var.ssh_public_key == "" ? null : aws_key_pair.admin[0].key_name

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb
    encrypted   = true
  }

  metadata_options {
    http_tokens   = "required" # IMDSv2 강제 — SSRF 로 인스턴스 자격증명 탈취 방지
    http_endpoint = "enabled"
  }

  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    region                 = var.region
    permetric_domain       = var.permetric_domain
    certbot_email          = var.certbot_email
    node_major             = var.node_major
    github_app_id          = var.github_app_id
    github_app_slug        = var.github_app_slug
    github_oauth_client_id = var.github_oauth_client_id
    llm_model              = var.llm_model
    secret_names           = local.secret_names
  })

  tags = { Name = "permetric" }
}
