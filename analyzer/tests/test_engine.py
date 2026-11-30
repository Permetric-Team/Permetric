"""판정 엔진 검증 하네스 — 결정론·soundness(FP=0)·completeness(FN=0).

실행: cd /home/claude/iacsec && python -m pytest -q
"""
from __future__ import annotations

import os

from analyzer.core.engine import analyze
from analyzer.evidence.attach import attach_evidence
from analyzer.report import to_json

REPOS = os.path.join(os.path.dirname(__file__), "..", "..", "test-repos")


def _r(name):
    return analyze(os.path.join(REPOS, name), name)


# ── 결정론 ──────────────────────────────────────────────
def test_determinism_identical_output():
    a = to_json(_r("repo1-mixed"))
    b = to_json(_r("repo1-mixed"))
    assert a == b, "동일 입력 → 동일 출력이어야 함(결정론)"


def test_determinism_all_repos():
    for name in sorted(os.listdir(REPOS)):
        if not os.path.isdir(os.path.join(REPOS, name)):
            continue
        assert to_json(_r(name)) == to_json(_r(name))


# ── soundness: FP=0 ─────────────────────────────────────
def test_clean_repo_no_findings():
    rep = _r("repo2-clean")
    assert rep.stats["findings_total"] == 0, "최소권한 레포는 오탐이 없어야 함(FP=0)"


def test_confirmed_are_proven():
    """모든 CONFIRMED는 decision_trace의 판정 체크가 모두 통과해야(증명됨)."""
    for name in ("repo1-mixed", "repo3-trust", "repo4-managed", "repo6-scale"):
        rep = _r(name)
        for f in rep.findings:
            if f.tier == "CONFIRMED":
                assert all(t.passed for t in f.decision_trace), \
                    f"{name}:{f.id} CONFIRMED인데 미통과 체크 존재 → soundness 위반"


def test_passrole_requires_launcher():
    """PassRole만 있고 서비스 생성 액션이 없으면 권한상승으로 CONFIRMED하지 않음."""
    rep = _r("repo3-trust")
    passonly = [f for f in rep.findings if f.principal == "aws_iam_role.passonly"]
    assert not any(f.rule == "PRIVESC-PASSROLE" for f in passonly)


# ── completeness: FN=0 ──────────────────────────────────
def test_unevaluable_surfaced_as_potential():
    """조건/NotAction 등 판정불가는 숨기지 않고 POTENTIAL로 노출."""
    rep = _r("repo5-completeness")
    assert rep.stats["findings_total"] > 0, "판정불가 요소가 있으면 반드시 노출(FN=0)"
    assert rep.stats["confirmed"] == 0, "판정불가는 CONFIRMED가 되어선 안 됨"
    for f in rep.findings:
        assert f.tier == "POTENTIAL"
        assert f.reason_potential, "POTENTIAL은 사유가 있어야 함"


def test_conditional_admin_is_potential():
    rep = _r("repo1-mixed")
    cond = [f for f in rep.findings if f.principal == "aws_iam_role.cond"]
    assert cond and all(f.tier == "POTENTIAL" for f in cond)


# ── 탐지 정확성 ─────────────────────────────────────────
def test_admin_wildcard_detected():
    rep = _r("repo1-mixed")
    assert any(f.rule == "ADMIN-WILDCARD" and f.tier == "CONFIRMED"
               and f.principal == "aws_iam_role.admin" for f in rep.findings)


def test_managed_policy_attachment_resolved():
    """관리형 정책이 attachment로 주체에 연결되어 판정되어야."""
    rep = _r("repo4-managed")
    assert any(f.rule == "ADMIN-WILDCARD" and f.principal == "aws_iam_role.worker"
               for f in rep.findings)


def test_reachability_assume_admin():
    rep = _r("repo1-mixed")
    reach = [f for f in rep.findings if f.rule == "REACH-ASSUME-ADMIN"]
    assert any(f.principal == "aws_iam_role.lowpriv" for f in reach)


def test_trust_public_detected():
    rep = _r("repo3-trust")
    assert any(f.rule == "TRUST-PUBLIC" for f in rep.findings)


# ── 증거 계층이 판정을 바꾸지 않음 ──────────────────────
def test_evidence_does_not_change_judgment():
    rep = _r("repo1-mixed")
    tiers_before = [(f.id, f.tier, f.severity) for f in rep.findings]
    attach_evidence(rep)
    tiers_after = [(f.id, f.tier, f.severity) for f in rep.findings]
    assert tiers_before == tiers_after, "증거 부착이 판정(tier/severity)을 변경하면 안 됨(0/0 전제)"
    assert all(f.evidence.get("source") == "static-kb" for f in rep.findings)


# ── 관리형 정책 해석(Phase 5) ──────────────────────────
def test_managed_admin_resolved_to_confirmed():
    """AWS 관리형 AdministratorAccess 부착 → ADMIN-WILDCARD CONFIRMED로 해석."""
    rep = _r("repo11-managed-hcl")
    assert any(
        f.rule == "ADMIN-WILDCARD"
        and f.tier == "CONFIRMED"
        and f.principal == "aws_iam_role.admin_managed"
        for f in rep.findings
    ), "관리형 AdministratorAccess는 전체 관리자(CONFIRMED)로 해석돼야 함"


def test_unknown_managed_stays_unresolved():
    """KB에 없는 관리형 정책은 해석하지 않고 미해결로 정직하게 남긴다(FN=0)."""
    rep = _r("repo11-managed-hcl")
    assert rep.ingestion_manifest["unresolvedRefs"] >= 1, \
        "알 수 없는 관리형 정책은 미해결로 집계돼야 함"
    # 미지원 벤더 정책 주체엔 관리자 판정이 붙지 않아야(추측 금지, FP=0)
    assert not any(
        f.principal == "aws_iam_role.unknown_managed" for f in rep.findings
    ), "미해결 관리형 정책으로 판정을 지어내면 안 됨(soundness)"


# ── HCL 확장: jsonencode·policy_document 리터럴 평가(Phase 6) ──
def test_jsonencode_literal_evaluated():
    """리터럴 jsonencode 정책 본문은 평가돼 판정 대상이 된다."""
    rep = _r("repo11-managed-hcl")
    assert any(
        f.rule == "PRIVESC-PASSROLE" and f.principal == "aws_iam_role.je_role"
        for f in rep.findings
    ), "리터럴 jsonencode(PassRole+생성)는 CONFIRMED로 평가돼야 함"


def test_policy_document_evaluated():
    """aws_iam_policy_document 참조는 정책으로 변환돼 판정 대상이 된다."""
    rep = _r("repo11-managed-hcl")
    assert any(
        f.rule == "CRED-THEFT" and f.principal == "aws_iam_role.doc_role"
        for f in rep.findings
    ), "policy_document(iam:CreateAccessKey)는 CRED-THEFT로 평가돼야 함"


def test_dynamic_jsonencode_not_confirmed():
    """변수·동적 요소가 포함된 jsonencode는 평가하지 않고 미지원으로 노출(추측 금지)."""
    rep = _r("repo11-managed-hcl")
    assert not any(
        f.principal == "aws_iam_role.var_role" for f in rep.findings
    ), "변수 포함 정책으로 판정을 지어내면 안 됨(soundness)"
    assert any(
        "변수" in u or "동적" in u
        for u in rep.ingestion_manifest["unsupportedDetected"]
    ), "평가 불가한 동적 정책은 미지원으로 정직하게 노출돼야 함(FN=0)"


# ── suggestedFix 부착(Phase 4) ─────────────────────────
def test_suggested_fix_attached():
    """근거 부착 시 규칙별 읽기전용 수정 예시(suggested_fix)가 채워진다."""
    rep = _r("repo8-multi-escalation")
    attach_evidence(rep)
    fixed = [f for f in rep.findings if f.evidence.get("suggested_fix")]
    assert fixed, "CONFIRMED 규칙엔 수정 예시가 부착돼야 함"
    # 판정 불변 재확인(예시는 근거면 전용)
    assert all(f.evidence.get("source") == "static-kb" for f in rep.findings)
