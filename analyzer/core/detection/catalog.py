"""권한 상승/위험 액션 카탈로그 — 버전 핀 고정(재현성).

각 세트는 알려진 IAM 권한상승 기법(Rhino Security 등 공개 연구 기반)에 대응.
"""
from __future__ import annotations

CATALOG_VERSION = "2026.07-pin1-fix2"

# PassRole + 서비스 생성으로 역할 권한 탈취
PASSROLE = ("iam:PassRole",)
SERVICE_LAUNCH = (
    # 호출/코드 변경 API는 실행 역할을 전달하지 않으므로 PassRole 조합 근거가 아니다.
    "lambda:CreateFunction",
    "ec2:RunInstances", "glue:CreateJob", "glue:CreateDevEndpoint",
    "cloudformation:CreateStack", "datapipeline:CreatePipeline", "sagemaker:CreateNotebookInstance",
    "ecs:RunTask", "codebuild:CreateProject",
)

# Execution-role service principals; ECS tasks assume roles, not ecs.amazonaws.com.
LAUNCH_SERVICE_PRINCIPALS = {
    "lambda:CreateFunction": "lambda.amazonaws.com",
    "ec2:RunInstances": "ec2.amazonaws.com",
    "glue:CreateJob": "glue.amazonaws.com",
    "glue:CreateDevEndpoint": "glue.amazonaws.com",
    "cloudformation:CreateStack": "cloudformation.amazonaws.com",
    "datapipeline:CreatePipeline": "datapipeline.amazonaws.com",
    "sagemaker:CreateNotebookInstance": "sagemaker.amazonaws.com",
    "ecs:RunTask": "ecs-tasks.amazonaws.com",
    "codebuild:CreateProject": "codebuild.amazonaws.com",
}

# 정책 조작 기반 자기-권한상승
POLICY_TAMPER = (
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
    "iam:AddUserToGroup",
)

# 자격증명 탈취
CRED_THEFT = (
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "iam:CreateServiceSpecificCredential", "iam:ResetServiceSpecificCredential",
)

# 신뢰정책/역할 조작
TRUST_TAMPER = ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole")

# 서비스 전체 관리자(폭)
SERVICE_ADMIN = ("iam:*", "sts:*", "s3:*", "ec2:*", "lambda:*")

# 데이터 노출(S3)
S3_READ = ("s3:GetObject", "s3:*", "s3:ListBucket")

# 심각도 기본값(규칙별)
SEVERITY = {
    "ADMIN-WILDCARD": "critical",
    "PRIVESC-PASSROLE": "critical",
    "PRIVESC-POLICY": "critical",
    "CRED-THEFT": "critical",
    "TRUST-PUBLIC": "high",
    "REACH-ASSUME-ADMIN": "critical",
    "S3-PUBLIC": "high",
    "SERVICE-ADMIN": "high",
}
