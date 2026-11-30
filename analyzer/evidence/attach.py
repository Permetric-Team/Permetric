"""증거/설명 계층 — 판정 결과에 표준 근거·한국어 설명·읽기전용 권장을 부착.

⚠️ 판정에 절대 개입하지 않는다(핵심 0/0). 정적 지식베이스(KB) 기반이며,
LLM 설명 생성은 문서화된 확장 지점(여기서는 결정론 KB만 사용 → 재현성).
자동 코드수정·PR 없음(D-13): remediation은 '읽기전용 권고 문구'일 뿐.
"""
from __future__ import annotations

from ..core.model import Report

# 규칙 → 표준 근거 KB(버전 핀)
KB = {
    "ADMIN-WILDCARD": {
        "standard": "CIS AWS 1.16 / AWS Well-Architected SEC03",
        "technique": "Excessive Privilege (전체 관리자)",
        "explain": "이 주체는 Action:* / Resource:* 를 부여받아 계정의 모든 리소스를 제어할 수 있습니다. 최소 권한 원칙에 정면으로 위배됩니다.",
        "remediation": "권한을 실제 필요한 액션·리소스로 축소하고, 관리 작업은 별도 승인 경계(Permissions Boundary)로 제한하세요.",
        "suggested_fix": (
            "# 와일드카드(*) 대신 실제 필요한 액션·리소스만 허용\n"
            "statement {\n"
            "  effect    = \"Allow\"\n"
            "  actions   = [\"s3:GetObject\", \"s3:PutObject\"]   # 예시 — 실제 사용 액션으로 교체\n"
            "  resources = [\"arn:aws:s3:::my-bucket/*\"]        # 특정 ARN으로 제한\n"
            "}"
        ),
        "refs": ["https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"],
    },
    "SERVICE-ADMIN": {
        "standard": "AWS Well-Architected SEC03",
        "technique": "Service-wide Admin (서비스 전체 관리자)",
        "explain": "특정 서비스 전체(iam:* 등)에 대한 관리 권한은 권한 상승·자원 조작의 발판이 됩니다.",
        "remediation": "와일드카드 액션을 구체 액션 목록으로 대체하고 리소스 ARN을 명시하세요.",
        "suggested_fix": (
            "# iam:* 같은 서비스 전체 와일드카드를 구체 액션으로 대체\n"
            "actions = [\n"
            "  \"iam:GetRole\", \"iam:ListRolePolicies\"   # 예시 — 필요한 읽기 액션만\n"
            "]\n"
            "# 쓰기·정책변경 액션은 별도 관리자 역할로 분리"
        ),
        "refs": [],
    },
    "PRIVESC-PASSROLE": {
        "standard": "MITRE ATT&CK T1548 / Rhino iam_passrole",
        "technique": "PassRole + 서비스 생성 권한상승",
        "explain": "iam:PassRole 과 리소스 생성 권한(lambda/ec2 등)을 함께 가지면, 더 높은 권한의 역할을 새 리소스에 부여해 그 권한으로 코드를 실행할 수 있습니다.",
        "remediation": "PassRole 대상 역할을 특정 ARN으로 제한하고, iam:PassRole 에 서비스 조건(iam:PassedToService)을 부여하세요.",
        "suggested_fix": (
            "# PassRole 대상을 특정 역할로 좁히고 전달 서비스를 조건으로 못박기\n"
            "statement {\n"
            "  effect    = \"Allow\"\n"
            "  actions   = [\"iam:PassRole\"]\n"
            "  resources = [\"arn:aws:iam::<ACCOUNT>:role/lambda-exec-role\"]  # * 금지\n"
            "  condition {\n"
            "    test     = \"StringEquals\"\n"
            "    variable = \"iam:PassedToService\"\n"
            "    values   = [\"lambda.amazonaws.com\"]\n"
            "  }\n"
            "}"
        ),
        "refs": ["https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"],
    },
    "PRIVESC-POLICY": {
        "standard": "Rhino iam_attach / iam_put_policy",
        "technique": "정책 조작 자기-권한상승",
        "explain": "정책 부착/수정 권한으로 관리자 정책을 자신 또는 자신이 통제하는 역할에 붙여 권한을 스스로 승격할 수 있습니다.",
        "remediation": "정책 부착/버전 관리 액션을 관리자에게만 허용하고, 대상 리소스를 제한하세요.",
        "suggested_fix": (
            "# 정책 부착/수정 액션은 대상 리소스를 제한(자기 자신 부착 차단)\n"
            "statement {\n"
            "  effect    = \"Allow\"\n"
            "  actions   = [\"iam:AttachRolePolicy\"]\n"
            "  resources = [\"arn:aws:iam::<ACCOUNT>:role/app-*\"]  # 관리 대상만, 자기 역할 제외\n"
            "  condition {\n"
            "    test     = \"ArnEquals\"\n"
            "    variable = \"iam:PolicyARN\"\n"
            "    values   = [\"arn:aws:iam::<ACCOUNT>:policy/app-scoped\"]  # 관리자 정책 부착 차단\n"
            "  }\n"
            "}"
        ),
        "refs": [],
    },
    "CRED-THEFT": {
        "standard": "MITRE ATT&CK T1098 / Rhino iam_createkey",
        "technique": "자격증명 생성·탈취",
        "explain": "다른 사용자의 액세스 키/로그인 프로필을 생성·변경할 수 있어 타 사용자 계정을 탈취할 수 있습니다.",
        "remediation": "자격증명 생성 액션을 self(계정 소유 리소스)로만 제한하세요.",
        "suggested_fix": (
            "# 액세스 키 관리는 '자기 자신'으로만 제한(${aws:username} 변수 사용)\n"
            "statement {\n"
            "  effect    = \"Allow\"\n"
            "  actions   = [\"iam:CreateAccessKey\", \"iam:DeleteAccessKey\"]\n"
            "  resources = [\"arn:aws:iam::<ACCOUNT>:user/$${aws:username}\"]  # 타 사용자 대상 차단\n"
            "}"
        ),
        "refs": [],
    },
    "TRUST-PUBLIC": {
        "standard": "CIS AWS / Confused Deputy",
        "technique": "공개 신뢰정책(과대 위임)",
        "explain": "신뢰정책 Principal 이 '*' 또는 임의 계정으로 열려 있어, 외부 주체가 이 역할을 위임받을 수 있습니다.",
        "remediation": "신뢰 주체를 특정 계정/역할로 좁히고 sts:ExternalId 조건을 추가하세요.",
        "suggested_fix": (
            "# 신뢰 주체를 특정 계정/역할로 좁히고 ExternalId로 혼동된 대리인 방지\n"
            "assume_role_policy = jsonencode({\n"
            "  Version = \"2012-10-17\"\n"
            "  Statement = [{\n"
            "    Effect    = \"Allow\"\n"
            "    Principal = { AWS = \"arn:aws:iam::<TRUSTED_ACCOUNT>:root\" }  # * 금지\n"
            "    Action    = \"sts:AssumeRole\"\n"
            "    Condition = { StringEquals = { \"sts:ExternalId\" = \"<UNIQUE_ID>\" } }\n"
            "  }]\n"
            "})"
        ),
        "refs": [],
    },
    "REACH-ASSUME-ADMIN": {
        "standard": "Attack Path (도달성)",
        "technique": "AssumeRole 체인으로 관리자 도달",
        "explain": "이 주체는 sts:AssumeRole 로 관리자 권한 역할을 위임받아, 사실상 관리자 권한에 도달합니다(권한 상승 경로).",
        "remediation": "AssumeRole 대상을 최소 역할로 제한하고 관리자 역할의 신뢰 주체를 좁히세요.",
        "suggested_fix": (
            "# AssumeRole 대상을 최소 역할로 제한(Resource='*' 금지)\n"
            "statement {\n"
            "  effect    = \"Allow\"\n"
            "  actions   = [\"sts:AssumeRole\"]\n"
            "  resources = [\"arn:aws:iam::<ACCOUNT>:role/read-only\"]  # 관리자 역할 제외\n"
            "}"
        ),
        "refs": [],
    },
    "S3-PUBLIC": {
        "standard": "CIS AWS 2.1 / S3 Block Public Access",
        "technique": "S3 버킷 공개 노출",
        "explain": "버킷 정책이 익명(Principal:*)에게 객체 읽기를 허용해 데이터가 공개될 수 있습니다.",
        "remediation": "S3 Block Public Access를 켜고 버킷 정책의 Principal 을 특정 주체로 제한하세요.",
        "suggested_fix": (
            "# 계정·버킷 수준 공개 차단을 켜기(정책보다 우선 적용)\n"
            "resource \"aws_s3_bucket_public_access_block\" \"this\" {\n"
            "  bucket                  = aws_s3_bucket.my_bucket.id\n"
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}"
        ),
        "refs": [],
    },
}


def attach_evidence(report: Report) -> Report:
    """각 finding에 KB 근거를 부착. 판정(tier/severity)은 변경하지 않는다."""
    for f in report.findings:
        kb = KB.get(f.rule, {})
        f.evidence = {
            "standard": kb.get("standard", ""),
            "technique": kb.get("technique", f.rule),
            "explain_ko": kb.get("explain", ""),
            "remediation_ko": kb.get("remediation", ""),
            "suggested_fix": kb.get("suggested_fix", ""),  # 읽기전용 Terraform 예시(D-13: 자동적용 없음)
            "refs": kb.get("refs", []),
            "source": "static-kb",   # LLM 아님(재현성). LLM 설명은 확장 지점.
        }
    return report
