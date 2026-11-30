"""결정론 판정 규칙 — 각 규칙은 증명 가능하면 CONFIRMED, 미결 요소가 있으면 POTENTIAL.

soundness(FP=0): CONFIRMED는 시뮬레이션으로 증명된 것만.
completeness(FN=0): 조건/NotX/미해결 대상은 숨기지 않고 POTENTIAL로 노출.
"""
from __future__ import annotations

import hashlib
import re

from ..model import Finding, Statement, TraceStep
from ..simulator.policy_sim import action_matches, resource_is_wildcard, stmt_allows_target
from . import catalog


def _fid(rule: str, principal: str, extra: str) -> str:
    h = hashlib.sha1(f"{rule}|{principal}|{extra}".encode()).hexdigest()[:8]
    return f"{rule}-{h}"


def _mk(rule, title, principal, tier, statements, actions, resources, trace, potential="", choke=False):
    return Finding(
        id=_fid(rule, principal, "".join(sorted(actions)) + "".join(sorted(resources))),
        rule=rule,
        title=title,
        tier=tier,
        severity=catalog.SEVERITY.get(rule, "medium"),
        principal=principal,
        resources=tuple(sorted(set(resources))),
        actions=tuple(sorted(set(actions))),
        decision_trace=trace,
        reason_potential=potential,
        chokepoint=choke,
    )


def _tier_for(st: Statement) -> tuple[str, str]:
    """미결 요소가 있으면 POTENTIAL로 강등하고 이유를 반환."""
    if st.has_condition:
        return "POTENTIAL", "Condition이 존재하여 로컬 시뮬레이터로 판정 불가(3치)"
    if st.not_action:
        return "POTENTIAL", "NotAction은 여집합 허용이라 정확 판정 불가"
    if st.not_resource:
        return "POTENTIAL", "NotResource는 여집합 대상이라 정확 판정 불가"
    if st.not_principal:
        return "POTENTIAL", "NotPrincipal은 여집합 주체라 정확 판정 불가"
    return "CONFIRMED", ""


def _deny_shadow(denies: list[Statement], hit_actions) -> str:
    """같은 주체의 Deny 문장이 hit 액션을 가릴 수 있으면 사유를 반환(없으면 "").

    Allow/Deny 우선순위(명시적 Deny 우선)는 로컬 시뮬레이터로 증명하지 않으므로,
    겹칠 가능성만 있어도 CONFIRMED 를 내리지 않는다(보수적 강등 · 0/0 규율).
    """
    for d in denies:
        if d.not_action:
            return "Deny(NotAction) 문장 존재"
        for p in d.actions:
            if p == "*":
                return "Deny Action:* 문장 존재"
            for a in hit_actions:
                if a == "*" or action_matches(p, a) or action_matches(a, p):
                    return f"Deny 문장이 {p} 를 거부"
    return ""


def _apply_deny(tier: str, reason: str, denies: list[Statement], hit_actions) -> tuple[str, str]:
    """Deny 가 겹치면 POTENTIAL 로 강등. 이미 POTENTIAL 이면 사유만 유지."""
    shadow = _deny_shadow(denies, hit_actions)
    if not shadow:
        return tier, reason
    if tier == "CONFIRMED":
        return "POTENTIAL", f"{shadow} — Allow/Deny 우선순위는 로컬 시뮬레이터로 판정하지 않음(보수적 강등)"
    return tier, reason


def _self_scoped(resources) -> bool:
    """Resource 가 전부 '호출자 본인'으로 한정돼 있는가(…:user/${aws:username}).

    본인 액세스 키·비밀번호 관리는 AWS 가 권장하는 자기 관리 정책이며,
    다른 주체의 자격증명을 만들 수 없으므로 자격증명 탈취가 성립하지 않는다.
    heredoc 안에서는 Terraform 이스케이프($${…})로 남으므로 두 표기를 모두 본다.
    """
    own_user = r"arn:aws(?:-[a-z0-9-]+)?:iam::[^:]+:user/(?:[^/*?${}]+/)*\$\{(?i:aws:username)\}"
    return bool(resources) and all(
        re.fullmatch(own_user, r.replace("$${", "${")) is not None for r in resources
    )


def detect_for_principal(principal: str, statements: list[Statement]) -> list[Finding]:
    """한 주체의 Allow 문장 집합에 대해 모든 규칙을 적용(Deny 문장은 강등 근거로만 사용)."""
    findings: list[Finding] = []
    allows = [s for s in statements if s.effect == "Allow"]
    denies = [s for s in statements if s.effect == "Deny"]

    for st in allows:
        base_tier0, base_reason0 = _tier_for(st)
        base_tier, base_reason = _apply_deny(base_tier0, base_reason0, denies, st.actions)

        # R1: 와일드카드 관리자 (Action * & Resource *)
        if not st.not_action and any(a == "*" for a in st.actions) and resource_is_wildcard(st.resources):
            tr = [
                TraceStep("Effect=Allow", True, f"Sid={st.sid or '-'}"),
                TraceStep("Action에 '*' 포함", True, "전체 액션 허용"),
                TraceStep("Resource='*'", True, "전체 리소스"),
                TraceStep("Deny/Boundary로 축소되는가", base_tier == "CONFIRMED", base_reason or "축소 없음"),
            ]
            findings.append(_mk("ADMIN-WILDCARD", "전체 관리자 권한(Action:* Resource:*)",
                                principal, base_tier, [st], st.actions, st.resources, tr,
                                base_reason, choke=True))
            continue  # 관리자면 하위 규칙은 중복

        # R8: 서비스 전체 관리자 (iam:* 등 & Resource *)
        ok, hit = stmt_allows_target(st, catalog.SERVICE_ADMIN)
        if ok and resource_is_wildcard(st.resources):
            tr = [
                TraceStep("Effect=Allow", True, ""),
                TraceStep("서비스 와일드카드 액션", True, ",".join(hit)),
                TraceStep("Resource='*'", True, ""),
                TraceStep("미결 요소 없음", base_tier == "CONFIRMED", base_reason),
            ]
            findings.append(_mk("SERVICE-ADMIN", f"서비스 관리자 권한({','.join(hit)})",
                                principal, base_tier, [st], tuple(hit), st.resources, tr, base_reason))

        # R4: 자격증명 탈취
        ok, hit = stmt_allows_target(st, catalog.CRED_THEFT)
        if ok and not st.not_resource and _self_scoped(st.resources):
            ok = False   # 본인 자격증명만 다룸 → 타 주체 탈취 불성립
        if ok:
            tr = [TraceStep("Effect=Allow", True, ""),
                  TraceStep("자격증명 생성/변경 액션", True, ",".join(hit)),
                  TraceStep("대상이 본인으로 한정되지 않음", True,
                            "*" if resource_is_wildcard(st.resources) else ",".join(st.resources))]
            findings.append(_mk("CRED-THEFT", f"자격증명 탈취 가능({','.join(hit)})",
                                principal, base_tier, [st], tuple(hit), st.resources, tr, base_reason))

        # R3: 정책 조작 기반 권한상승
        ok, hit = stmt_allows_target(st, catalog.POLICY_TAMPER)
        if ok:
            tr = [TraceStep("Effect=Allow", True, ""),
                  TraceStep("정책 연결/수정 액션", True, ",".join(hit)),
                  TraceStep("자기 권한 상승 경로", True, "관리자 정책을 자신/역할에 부착 가능")]
            findings.append(_mk("PRIVESC-POLICY", f"정책 조작 권한상승({','.join(hit)})",
                                principal, base_tier, [st], tuple(hit), st.resources, tr, base_reason, choke=True))

    # R2: PassRole + 서비스 생성(문장 간 결합)
    pass_ok = any(stmt_allows_target(s, catalog.PASSROLE)[0] for s in allows)
    launchers = sorted({h for s in allows for h in stmt_allows_target(s, catalog.SERVICE_LAUNCH)[1]})
    if pass_ok and launchers:
        # 미결 요소가 하나라도 있으면 POTENTIAL
        rel = [s for s in allows if stmt_allows_target(s, catalog.PASSROLE)[0] or stmt_allows_target(s, catalog.SERVICE_LAUNCH)[0]]
        # 미결 요소 없는 PassRole 문장과 미결 요소 없는 서비스 생성 문장이 각각 하나라도 있으면
        # 그 조합만으로 증명된다. 무관한 조건부 문장(예: 조건부 Action:*)이 섞여 있다고
        # 증명된 조합까지 POTENTIAL 로 내리지 않는다.
        clean_pass = any(stmt_allows_target(s, catalog.PASSROLE)[0] and not s.unevaluable
                         for s in allows)
        clean_launch = any(stmt_allows_target(s, catalog.SERVICE_LAUNCH)[0] and not s.unevaluable
                           for s in allows)
        uneval = not (clean_pass and clean_launch)
        tier = "POTENTIAL" if uneval else "CONFIRMED"
        reason = "관련 문장에 Condition/NotX 존재" if uneval else ""
        tier, reason = _apply_deny(tier, reason, denies, ("iam:PassRole", *launchers))
        uneval = uneval or tier == "POTENTIAL"
        res = tuple(sorted({r for s in rel for r in s.resources}))
        tr = [TraceStep("iam:PassRole 보유", True, ""),
              TraceStep("서비스 생성 액션 보유", True, ",".join(launchers)),
              TraceStep("전달 역할로 권한 승계 가능", True, "생성 리소스가 PassRole 대상 역할로 실행"),
              TraceStep("미결 요소 없음", not uneval, reason or "없음")]
        findings.append(_mk("PRIVESC-PASSROLE", "PassRole+서비스 생성 권한상승",
                            principal, tier, rel, ("iam:PassRole", *launchers), res, tr, reason, choke=True))

    return findings


def detect_trust(entity_name: str, trust: list[Statement]) -> list[Finding]:
    """신뢰정책 공개/과대 위임 탐지(R6-trust)."""
    out: list[Finding] = []
    denies = [st for st in trust if st.effect == "Deny"]
    for st in trust:
        if st.effect != "Allow":
            continue
        assume_ok, assume_actions = stmt_allows_target(st, ("sts:AssumeRole",))
        if not assume_ok:
            continue
        public = any(p in ("*", "arn:aws:iam::*:root") or p.endswith(":root") and "*" in p for p in st.principals)
        star = any(p == "*" for p in st.principals)
        if st.not_principal:
            # NotPrincipal="*"는 전체 주체 제외이며 공개 허용과 반대다.
            public = bool(st.principals) and not star
            star = False
        if star or public:
            tier, reason = _tier_for(st)
            tier, reason = _apply_deny(tier, reason, denies, assume_actions)
            tr = [TraceStep("Effect=Allow", True, ""),
                  TraceStep("공개 주체 범위", not st.not_principal,
                            "NotPrincipal 여집합은 판정 불가" if st.not_principal else ",".join(st.principals)),
                  TraceStep("역할 위임 액션 허용", True, ",".join(assume_actions)),
                  TraceStep("미결 요소 없음", tier == "CONFIRMED", reason or "없음")]
            out.append(_mk("TRUST-PUBLIC", "신뢰정책 공개(임의 주체가 역할 위임 가능)",
                           entity_name, tier, [st], ("sts:AssumeRole",), st.resources or ("*",), tr, reason))
    return out


def detect_s3_public(entity_name: str, statements: list[Statement]) -> list[Finding]:
    """S3 버킷 정책 공개 노출(R6-s3)."""
    out: list[Finding] = []
    denies = [st for st in statements if st.effect == "Deny"]
    for st in statements:
        if st.effect != "Allow":
            continue
        star = any(p == "*" for p in st.principals)
        public = bool(st.principals) and not star if st.not_principal else star
        ok, hit = stmt_allows_target(st, catalog.S3_READ)
        if public and ok:
            tier, reason = _tier_for(st)
            tier, reason = _apply_deny(tier, reason, denies, hit)
            tr = [TraceStep("Effect=Allow", True, ""),
                  TraceStep("공개 주체 범위", not st.not_principal,
                            "NotPrincipal 여집합은 판정 불가" if st.not_principal else "Principal='*'"),
                  TraceStep("객체 읽기 액션", True, ",".join(hit)),
                  TraceStep("미결 요소 없음", tier == "CONFIRMED", reason or "없음")]
            out.append(_mk("S3-PUBLIC", "S3 버킷 공개 노출(익명 읽기)",
                           entity_name, tier, [st], tuple(hit), st.resources, tr, reason))
    return out
