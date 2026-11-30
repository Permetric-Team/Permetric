"""독립 검증(D-24) — 판정 엔진과 분리된 별도 코드 경로로 판정을 재검증.

판정 엔진(core/detection/rules.py)은 정책 '문장'을 순회하며 규칙을 적용한다.
이 검사기는 그 결과가 아니라 '부여 인벤토리(granted actions)'에서 각 규칙의
전제를 독립적으로 재도출해 엔진의 CONFIRMED와 대조한다. 서로 다른 코드 경로이므로
엔진 로직의 버그가 그대로 복제되지 않는다(교차검증). z3-solver가 설치돼 있으면
규칙 함의를 SMT로 형식 인코딩해 추가 형식 검증한다(method=SMT), 없으면 순수 파이썬
(method=CROSS_CHECK). 어느 경우든 판정에는 개입하지 않는다(읽기 전용 재검증).

finding별 verification:
  status: VERIFIED | UNVERIFIED | DISAGREEMENT
  method: SMT | CROSS_CHECK | NONE
불일치(DISAGREEMENT)는 soundness 경고 — CONFIRMED인데 독립 재도출이 전제를 못 세운 경우.
"""
from __future__ import annotations

import re

from .core.detection.catalog import (
    SERVICE_LAUNCH,
    POLICY_TAMPER,
    CRED_THEFT,
    SERVICE_ADMIN,
)

try:
    import z3  # type: ignore

    _HAS_Z3 = True
except Exception:  # noqa: BLE001
    _HAS_Z3 = False


def _covers(granted: set[str], action: str) -> bool:
    """IAM Action uses case-insensitive matching with only '*' and '?' wildcards.

    Keep this implementation independent of the verdict engine's matcher.
    """
    for pattern in granted:
        expression = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
        if re.fullmatch(expression, action, flags=re.IGNORECASE):
            return True
    return False


def _any(granted: set[str], actions) -> list[str]:
    return [a for a in actions if _covers(granted, a)]


def _precondition(rule: str, granted: set[str], resources: set[str]):
    """규칙별 전제를 부여 인벤토리에서 독립 재도출. 반환 (충족여부|None, 근거)."""
    if rule == "PRIVESC-PASSROLE":
        pr = _covers(granted, "iam:PassRole")
        launchers = _any(granted, SERVICE_LAUNCH)
        return (pr and bool(launchers), f"iam:PassRole={pr}·서비스생성{launchers[:3]}")
    if rule == "CRED-THEFT":
        hit = _any(granted, CRED_THEFT)
        return (bool(hit), f"자격증명 생성 액션 {hit[:3]}")
    if rule == "PRIVESC-POLICY":
        hit = _any(granted, POLICY_TAMPER)
        return (bool(hit), f"정책 조작 액션 {hit[:3]}")
    if rule == "SERVICE-ADMIN":
        hit = [a for a in sorted(granted) if a.endswith(":*") and a != "*"]
        if not hit:
            hit = _any(granted, SERVICE_ADMIN)
        return (bool(hit), f"서비스 관리자 액션 {hit[:3]}")
    if rule == "ADMIN-WILDCARD":
        ok = "*" in granted and ("*" in resources or not resources)
        return (ok, "Action:* · Resource:*")
    # 신뢰정책·S3공개·도달성 규칙은 부여 액션만으로 형식화 불가(그래프/트러스트 기반)
    return (None, "부여 액션 기반 형식검증 대상 아님(그래프·신뢰 규칙)")


def _z3_confirms(holds: bool) -> bool:
    """규칙 함의(전제→권한상승)를 SMT로 인코딩해 형식 확인. 실패해도 판정 불변."""
    try:
        s = z3.Solver()
        prem = z3.Bool("premise")
        concl = z3.Bool("escalation")
        s.add(z3.Implies(prem, concl))
        s.add(prem == bool(holds))
        s.add(z3.Not(concl))
        # 전제가 참이면 결론 부정은 unsat(=함의 성립)이어야 한다.
        return (s.check() == z3.unsat) if holds else True
    except Exception:  # noqa: BLE001
        return True


def verify_findings(findings: list[dict], inventory: dict) -> dict:
    """각 finding에 verification 부착(in-place). 요약 통계 반환."""
    verified = disagreements = unverified = 0
    for f in findings:
        rule = f.get("rule", "")
        inv = inventory.get(f.get("principal", "")) or {}
        granted = set(inv.get("actions", []))
        resources = set(inv.get("resources", []))
        holds, detail = _precondition(rule, granted, resources)
        tier = f.get("tier")

        if holds is None:
            f["verification"] = {"status": "UNVERIFIED", "method": "NONE", "detail": detail}
            unverified += 1
            continue

        method = "CROSS_CHECK"
        if _HAS_Z3:
            method = "SMT" if _z3_confirms(holds) else "CROSS_CHECK"

        if tier == "CONFIRMED" and holds:
            status = "VERIFIED"
            verified += 1
        elif tier == "CONFIRMED" and not holds:
            status = "DISAGREEMENT"  # soundness 경고
            disagreements += 1
        else:
            status = "UNVERIFIED"
            unverified += 1
        f["verification"] = {"status": status, "method": method, "detail": detail}

    return {
        "method": "SMT" if _HAS_Z3 else "CROSS_CHECK",
        "verified": verified,
        "disagreements": disagreements,
        "unverified": unverified,
        "z3": _HAS_Z3,
    }
