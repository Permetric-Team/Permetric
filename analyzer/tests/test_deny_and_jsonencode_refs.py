"""Deny 문장 보수적 강등 · jsonencode 참조식 유지 — 회귀 테스트.

배경(2026-10): 팀 검증 중 발견된 오탐·미탐 2건.
  1) 같은 정책에 Allow * 와 Deny * 가 있으면 명시적 Deny 가 우선인데 ADMIN-WILDCARD 가
     CONFIRMED 로 나왔다(Deny 문장을 아예 읽지 않음).
  2) jsonencode({...}) 안에 ${aws_s3_bucket.b.arn} 같은 참조식이 있으면 정책 전체가
     버려져 0건이 됐다(heredoc 경로는 같은 참조식을 문자열로 두고 정상 판정).
"""
from __future__ import annotations

import os

from analyzer.core.engine import analyze

REPOS = os.path.join(os.path.dirname(__file__), "..", "..", "test-repos")


def _r(name):
    return analyze(os.path.join(REPOS, name), name)


# ── 1) Deny 문장이 있으면 CONFIRMED 를 내리지 않는다 ────────────
def test_allow_and_deny_wildcard_is_not_confirmed():
    rep = _r("repo13-deny-wildcard")
    admin = [f for f in rep.findings if f.rule == "ADMIN-WILDCARD" and f.principal == "aws_iam_role.r"]
    assert admin, "Allow * 자체는 노출되어야 한다(FN=0)"
    assert all(f.tier == "POTENTIAL" for f in admin), "명시적 Deny 가 있으면 확정 불가"
    assert all("Deny" in (f.reason_potential or "") for f in admin), "강등 사유에 Deny 가 드러나야 한다"
    assert rep.stats["confirmed"] == 0


def test_deny_on_unrelated_action_does_not_demote_specific_rule():
    """겹치지 않는 Deny(예: s3:DeleteBucket)는 iam:PassRole 기반 판정을 강등하지 않는다."""
    from analyzer.core.detection.rules import _deny_shadow
    from analyzer.core.model import Statement

    deny = Statement(sid="d", effect="Deny", actions=("s3:DeleteBucket",), resources=("*",))
    assert _deny_shadow([deny], ("iam:PassRole",)) == ""
    assert _deny_shadow([deny], ("*",)) != "", "Allow * 는 어떤 Deny 와도 겹친다"
    deny_all = Statement(sid="d2", effect="Deny", actions=("*",), resources=("*",))
    assert _deny_shadow([deny_all], ("iam:PassRole",)) != ""


# ── 2) jsonencode 안의 참조식은 정책을 버리지 않는다 ─────────────
def test_jsonencode_with_resource_reference_still_judged():
    rep = _r("repo14-jsonencode-ref")
    assert any(
        f.rule == "ADMIN-WILDCARD" and f.tier == "CONFIRMED" and f.principal == "aws_iam_role.r"
        for f in rep.findings
    ), "Resource 의 ${aws_s3_bucket.b.arn} 참조 때문에 Allow * 가 누락되면 안 된다(FN=0)"
    assert any("참조식" in u for u in rep.ingestion_manifest["unsupportedDetected"]), \
        "참조식을 문자열로 유지했음을 매니페스트에 정직하게 남긴다"


def test_jsonencode_with_variable_action_is_still_unsupported():
    """Action 이 변수인 정책은 여전히 평가하지 않는다(기존 soundness 규칙 유지)."""
    rep = _r("repo11-managed-hcl")
    assert not any(f.principal == "aws_iam_role.var_role" for f in rep.findings)
    assert any("변수" in u or "동적" in u for u in rep.ingestion_manifest["unsupportedDetected"])
