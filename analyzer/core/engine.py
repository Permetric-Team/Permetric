"""판정 엔진 오케스트레이션 — 수집→정책해소→규칙→도달성→그래프→리포트.

순수 함수형·결정론(정렬·안정 해시, random/시각 없음).
"""
from __future__ import annotations

import hashlib

from ..core.detection import rules
from ..core.detection.catalog import CATALOG_VERSION, SEVERITY
from ..core.ingestion.loader import load_repo
from ..core.model import Finding, Report, Statement, TraceStep
from ..core.detection.catalog import PASSROLE, SERVICE_LAUNCH, LAUNCH_SERVICE_PRINCIPALS
from ..core.simulator import trust_sim
from ..core.simulator.policy_sim import action_matches, stmt_allows_target
from ..core.spg.builder import build_graph

# 관리자로 간주되는 규칙(도달성 대상 판정용)
ADMIN_RULES = {"ADMIN-WILDCARD", "SERVICE-ADMIN", "PRIVESC-PASSROLE", "PRIVESC-POLICY"}


def _service_of(action: str) -> str:
    """'s3:GetObject' → 's3', '*' → '*'."""
    if action == "*":
        return "*"
    return action.split(":", 1)[0] if ":" in action else action


def _granted_inventory(principal_stmts, names: dict) -> dict:
    """주체별 부여 액션 인벤토리(서비스 단위). 순수·결정론: Allow 문장에서 도출.
    미사용 권한 계산의 '부여' 원천이며 판정에는 개입하지 않는다."""
    inv: dict = {}
    for p, stmts in sorted(principal_stmts.items()):
        services: set[str] = set()
        actions: set[str] = set()
        resources: set[str] = set()
        all_services = False
        for st in stmts:
            if st.effect != "Allow" or st.not_action:
                continue
            for a in st.actions:
                actions.add(a)
                svc = _service_of(a)
                if svc == "*":
                    all_services = True
                else:
                    services.add(svc)
            for r in st.resources:
                resources.add(r)
        inv[p] = {
            "roleName": names.get(p, ""),
            "services": sorted(services),
            "allServices": all_services,
            "actions": sorted(actions),
            "resources": sorted(resources),
        }
    return inv


def _resolve(entities) -> tuple[dict[str, list[Statement]], dict[str, list[Statement]], list]:
    """주체→Allow/Deny 문장, 주체→신뢰문장 해소."""
    # 정책 주소 → 문장
    policy_stmts: dict[str, list[Statement]] = {}
    for e in entities:
        if e.kind == "policy":
            st: list[Statement] = []
            for pol in e.inline_policies:
                st.extend(pol.statements)
            policy_stmts[e.name] = st

    # 인라인 정책 소유자 연결(role_policy/user_policy는 meta_owner 보유)
    principal_stmts: dict[str, list[Statement]] = {}
    trust_stmts: dict[str, list[Statement]] = {}
    principals = []
    for e in entities:
        if e.kind in ("role", "user"):
            principals.append(e)
            principal_stmts.setdefault(e.name, [])
            if e.assume_role:
                trust_stmts[e.name] = e.assume_role.statements

    for e in entities:
        owner = getattr(e, "meta_owner", "")
        if e.kind == "policy" and owner:
            principal_stmts.setdefault(owner, []).extend(
                s for pol in e.inline_policies for s in pol.statements
            )
        if e.kind == "attachment":
            pol = getattr(e, "meta_policy", "")
            if owner and pol in policy_stmts:
                principal_stmts.setdefault(owner, []).extend(policy_stmts[pol])

    # 그룹 멤버십 전파(완전성): 유저 실효권한 = 자기정책 + 소속 그룹 정책.
    # IAM 의미상 그룹 멤버는 그룹의 모든 권한을 상속하므로, 유저 문장에 그룹 문장을 합친다.
    user_groups: dict[str, set[str]] = {}
    for e in entities:
        if e.kind != "membership":
            continue
        u = getattr(e, "meta_user", "")
        if u:
            for g in getattr(e, "meta_groups", []) or []:
                user_groups.setdefault(u, set()).add(g)
        g0 = getattr(e, "meta_group", "")
        if g0:
            for u2 in getattr(e, "meta_users", []) or []:
                user_groups.setdefault(u2, set()).add(g0)
    for user, groups in sorted(user_groups.items()):
        for g in sorted(groups):
            if g in principal_stmts:
                principal_stmts.setdefault(user, []).extend(principal_stmts[g])

    return principal_stmts, trust_stmts, principals


def _role_index(entities) -> dict[str, tuple[str, object]]:
    """역할 주소 → (name 속성, 신뢰정책). 위임 대상은 역할뿐이다(유저는 assume 대상이 아님)."""
    return {e.name: (e.logical, e.assume_role) for e in entities if e.kind == "role"}


def _home_accounts(entities, principal_stmts) -> set[str]:
    """레포의 배포 계정이라는 근거가 있는 계정 ID(trust_sim.home_accounts 참고)."""
    names = {
        "role": {e.logical for e in entities if e.kind == "role" and "${" not in e.logical},
        "user": {e.logical for e in entities if e.kind == "user" and "${" not in e.logical},
    }
    strings: list[str] = []
    for e in entities:
        if e.assume_role:
            for st in e.assume_role.statements:
                strings.extend(st.principals)
    for stmts in principal_stmts.values():
        for st in stmts:
            strings.extend(st.resources)
    return trust_sim.home_accounts(sorted(set(strings)), names)


def _caller_deny(denies: list[Statement], tgt: str, tgt_logical: str) -> str:
    """호출자 자신의 Deny 문장이 이 위임(sts:AssumeRole → tgt)과 겹치면 사유를 반환."""
    for d in denies:
        if d.not_action:
            if any(action_matches(a, "sts:AssumeRole") for a in d.actions):
                continue                      # sts:AssumeRole 은 Deny 대상에서 제외돼 있음
        elif not any(action_matches(a, "sts:AssumeRole") for a in d.actions):
            continue
        if d.not_resource or trust_sim.resource_matches_role(d.resources, tgt, tgt_logical) != trust_sim.NO:
            return ("호출자 정책에 이 위임과 겹치는 Deny 문장 존재"
                    " — Allow/Deny 우선순위는 판정하지 않음(보수적 강등)")
    return ""


def _reachability(principal_stmts, findings, entities) -> list[Finding]:
    """AssumeRole 도달성: 저권한 주체가 관리자 역할을 실제로 위임할 수 있으면 CONFIRMED.

    CONFIRMED 조건(전부 코드로 증명돼야 한다):
      1) 호출자에 sts:AssumeRole Allow 가 있고 그 Resource 가 대상 역할을 정확히 가리킨다
      2) 대상 역할의 신뢰정책이 호출자를 허용한다(서비스 전용 신뢰는 불성립)
      3) 호출자·대상 어느 쪽에도 이 위임과 겹치는 Deny 가 없다
      4) Condition/NotResource 등 미결 요소가 없다
    하나라도 '불성립'이면 경로를 만들지 않고, '판정 불가'면 POTENTIAL 로 내린다.
    """
    roles = _role_index(entities)
    # 호출자 종류·이름. 그룹(멤버가 권한을 상속)·미해석 소유자는 특정 ARN 과는 일치하지 않고
    # 신뢰정책이 '*'·계정 루트를 허용할 때만 성립한다.
    kinds = {e.name: e.kind for e in entities if e.kind in ("role", "user", "group")}
    logicals = {e.name: e.logical for e in entities if e.kind in ("role", "user", "group")}
    home = _home_accounts(entities, principal_stmts)

    admin_principals = {f.principal for f in findings if f.rule in ADMIN_RULES and f.tier == "CONFIRMED"}
    admin_targets = sorted(p for p in admin_principals if p in roles)
    # 이미 '확정된' 전체 관리자만 출발점에서 제외(자명한 노이즈 방지).
    # POTENTIAL 관리자는 관리자임이 증명되지 않았으므로 건너뛰지 않는다.
    admin_confirmed = {f.principal for f in findings
                       if f.rule == "ADMIN-WILDCARD" and f.tier == "CONFIRMED"}

    best: dict[tuple[str, str], Finding] = {}
    for p, stmts in sorted(principal_stmts.items()):
        if p in admin_principals or p in admin_confirmed:
            continue
        denies = [s for s in stmts if s.effect == "Deny"]
        for st in stmts:
            if st.effect != "Allow" or st.not_action:
                continue
            if not any(action_matches(a, "sts:AssumeRole") for a in st.actions):
                continue
            res_label = "*" if any(r == "*" for r in st.resources) else ",".join(st.resources)
            for tgt in admin_targets:
                if tgt == p:
                    continue
                tgt_logical, tgt_trust = roles[tgt]
                # 1) 대상 매칭 — 부분 문자열이 아니라 참조식·ARN 을 정확히 비교
                if st.not_resource:
                    matched = trust_sim.UNKNOWN
                else:
                    matched = trust_sim.resource_matches_role(st.resources, tgt, tgt_logical)
                if matched == trust_sim.NO:
                    continue
                # 2) 대상 역할의 신뢰정책
                trusted, trust_why = trust_sim.trust_allows(
                    tgt_trust, p, logicals.get(p, ""), kinds.get(p, "unknown"), home)
                if trusted == trust_sim.NO:
                    continue
                # 3) 호출자 쪽 Deny
                deny_why = _caller_deny(denies, tgt, tgt_logical)
                trust_deny = "Deny" in trust_why

                reasons = []
                if st.has_condition:
                    reasons.append("AssumeRole에 Condition 존재(판정 불가)")
                if matched == trust_sim.UNKNOWN:
                    reasons.append("Resource가 대상 역할을 가리키는지 코드로 확정 불가")
                if trusted == trust_sim.UNKNOWN:
                    reasons.append(trust_why)
                if deny_why:
                    reasons.append(deny_why)
                reason = " · ".join(reasons)
                tier = "POTENTIAL" if reasons else "CONFIRMED"

                h = hashlib.sha1(f"REACH|{p}|{tgt}".encode()).hexdigest()[:8]
                tr = [
                    TraceStep("sts:AssumeRole 보유", True, f"Resource={res_label}"),
                    TraceStep("Resource가 대상 역할을 가리킴", matched == trust_sim.YES,
                              tgt if matched == trust_sim.YES else "판정 불가"),
                    TraceStep("대상 역할이 관리자", True, f"{tgt} 는 CONFIRMED 관리자"),
                    TraceStep("대상 신뢰정책이 호출자를 허용", trusted == trust_sim.YES,
                              trust_why or "허용"),
                    TraceStep("겹치는 Deny 없음", not deny_why and not trust_deny,
                              deny_why or ("신뢰정책 Deny" if trust_deny else "없음")),
                    TraceStep("경로", True, f"{p} → (assume) → {tgt}"),
                    TraceStep("미결 요소 없음", not reasons, reason or "없음"),
                ]
                f = Finding(
                    id=f"REACH-ASSUME-ADMIN-{h}", rule="REACH-ASSUME-ADMIN",
                    title=f"AssumeRole로 관리자 역할 도달({tgt.split('.')[-1]})",
                    tier=tier, severity="critical", principal=p,
                    resources=(tgt,), actions=("sts:AssumeRole",),
                    decision_trace=tr, reason_potential=reason, chokepoint=True,
                )
                f.evidence = {"target": tgt}
                # 같은 (주체, 대상)을 여러 문장이 허용하면 가장 강한 판정을 남긴다.
                cur = best.get((p, tgt))
                if cur is None or (cur.tier == "POTENTIAL" and tier == "CONFIRMED"):
                    best[(p, tgt)] = f
    return [best[k] for k in sorted(best)]


def _refine_passrole(findings, principal_stmts, entities) -> list[Finding]:
    """PRIVESC-PASSROLE 의 '전달 대상'을 확인한다.

    규칙(rules.py)은 PassRole + 서비스 생성 액션의 '조합'만 본다. 권한상승이 성립하려면
    전달할 역할에 승계할 권한이 있어야 하므로, 대상이 특정 역할로 한정된 경우 여기서 확인한다.
      · Resource='*'                      → 그대로(임의 역할 전달 가능)
      · 대상이 레포 안 역할이고 권한 보유  → 그대로
      · 대상을 코드에서 확인할 수 없음     → POTENTIAL
      · 대상 역할 전부가 권한 정책이 없음  → 불성립(finding 제거)
    """
    roles = _role_index(entities)
    # 권한을 확인할 수 없는 역할: 해석 못 한 정책·레포 밖 정책이 붙어 있는 경우.
    resolved_policies = {e.name for e in entities if e.kind == "policy"}
    opaque: set[str] = set()
    for e in entities:
        owner = getattr(e, "meta_owner", "")
        if not owner:
            continue
        if e.kind == "attachment" and getattr(e, "meta_policy", "") not in resolved_policies:
            opaque.add(owner)
        if e.kind == "policy" and any(not pol.raw_ok for pol in e.inline_policies):
            opaque.add(owner)

    out: list[Finding] = []
    for f in findings:
        if f.rule != "PRIVESC-PASSROLE":
            out.append(f)
            continue
        pass_stmts = [s for s in principal_stmts.get(f.principal, [])
                      if s.effect == "Allow" and stmt_allows_target(s, PASSROLE)[0]]
        if any(s.not_resource or any(r == "*" for r in s.resources) for s in pass_stmts):
            out.append(f)
            continue
        pass_res = sorted({r for s in pass_stmts for r in s.resources})
        targets: set[str] = set()
        unresolved = False
        for r in pass_res:
            hit = False
            for addr, (logical, _trust) in sorted(roles.items()):
                m = trust_sim.match_entity_ref(r, addr, logical, "role")
                if m == trust_sim.YES:
                    targets.add(addr)
                    hit = True
                elif m == trust_sim.UNKNOWN:
                    unresolved = True
                    hit = True
            if not hit:
                unresolved = True          # 레포 밖 역할·해석 불가 참조
        launch_stmts = [s for s in principal_stmts.get(f.principal, [])
                        if stmt_allows_target(s, SERVICE_LAUNCH)[0]]
        powered: list[str] = []
        possible = unresolved
        for target in sorted(targets):
            permissions = principal_stmts.get(target, [])
            allows = [s for s in permissions if s.effect == "Allow"]
            if not allows and target not in opaque:
                continue
            clean_power = (any(not s.unevaluable for s in allows)
                           and not any(s.effect == "Deny" for s in permissions))
            clean_pass = any(
                not s.unevaluable and trust_sim.resource_matches_role(
                    s.resources, target, roles[target][0]) == trust_sim.YES
                for s in pass_stmts)
            for launch in launch_stmts:
                for action in stmt_allows_target(launch, SERVICE_LAUNCH)[1]:
                    service = LAUNCH_SERVICE_PRINCIPALS.get(action)
                    state, _why = (trust_sim.trust_allows(
                        roles[target][1], "", service, "service", set())
                        if service else (trust_sim.UNKNOWN, "Unknown service principal"))
                    if state == trust_sim.NO:
                        continue
                    if state == trust_sim.YES and clean_power and clean_pass and not launch.unevaluable:
                        powered.append(target)
                    else:
                        possible = True
        if powered:
            f.decision_trace.insert(3, TraceStep(
                "전달 대상 역할에 승계할 권한 존재", True, ",".join(powered)))
            f.decision_trace.insert(4, TraceStep(
                "실행 서비스가 대상 역할을 위임 가능", True, "대상 신뢰정책의 Service Principal 확인"))
            out.append(f)
        elif possible:
            why = "PassRole 대상 역할의 권한 또는 실행 서비스 신뢰를 코드에서 확정할 수 없음(조건·Deny·레포 밖 역할·미해석 정책)"
            f.decision_trace.insert(3, TraceStep("전달 대상 역할에 승계할 권한 존재", False, why))
            if f.tier == "CONFIRMED":
                f.tier = "POTENTIAL"
                f.reason_potential = why
            out.append(f)
        # else: 대상 역할 전부가 권한 정책 없음 → 승계할 권한이 없어 권한상승 불성립(제거)
    return out


def analyze(root: str, repo_name: str | None = None) -> Report:
    entities, manifest = load_repo(root)
    principal_stmts, trust_stmts, _principals = _resolve(entities)

    findings: list[Finding] = []
    for p, stmts in sorted(principal_stmts.items()):
        findings.extend(rules.detect_for_principal(p, stmts))
    for name, tstmts in sorted(trust_stmts.items()):
        findings.extend(rules.detect_trust(name, tstmts))
    for e in entities:
        if e.kind == "s3_bucket_policy":
            st = [s for pol in e.inline_policies for s in pol.statements]
            findings.extend(rules.detect_s3_public(e.name, st))

    findings = _refine_passrole(findings, principal_stmts, entities)
    findings.extend(_reachability(principal_stmts, findings, entities))

    # 서브섬션: 전체 관리자(ADMIN-WILDCARD) 주체는 하위 기법을 포함하므로 중복 제거(노이즈↓).
    # 단, 약한 판정이 강한 판정을 가리면 안 된다 — POTENTIAL 관리자는 CONFIRMED 하위 기법을
    # 흡수하지 못한다(관리자임이 증명되지 않았는데 증명된 위험을 숨기게 된다).
    def _absorbs(parent_tier: str, child_tier: str) -> bool:
        return parent_tier == "CONFIRMED" or child_tier == "POTENTIAL"

    admin_tier: dict[str, str] = {}
    for f in findings:
        if f.rule == "ADMIN-WILDCARD" and admin_tier.get(f.principal) != "CONFIRMED":
            admin_tier[f.principal] = f.tier
    subsumed = {"PRIVESC-PASSROLE", "PRIVESC-POLICY", "SERVICE-ADMIN", "CRED-THEFT", "REACH-ASSUME-ADMIN"}
    findings = [f for f in findings
                if not (f.rule in subsumed and f.principal in admin_tier
                        and _absorbs(admin_tier[f.principal], f.tier))]
    # iam:* 서비스 관리자는 iam 하위 기법(자격증명·정책조작)을 정의상 포함 → 같은 주체의 그 둘을 흡수.
    iam_tier: dict[str, str] = {}
    for f in findings:
        if (f.rule == "SERVICE-ADMIN" and any(a in ("iam:*", "*") for a in f.actions)
                and iam_tier.get(f.principal) != "CONFIRMED"):
            iam_tier[f.principal] = f.tier
    findings = [f for f in findings
                if not (f.rule in {"CRED-THEFT", "PRIVESC-POLICY"} and f.principal in iam_tier
                        and _absorbs(iam_tier[f.principal], f.tier))]

    # 결정론 정렬: 티어(CONFIRMED 먼저)→심각도→규칙→주체→id
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (0 if f.tier == "CONFIRMED" else 1,
                                 sev_order.get(f.severity, 9), f.rule, f.principal, f.id))
    # 중복 id 제거
    seen = set()
    uniq = []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            uniq.append(f)
    findings = uniq

    # 소스 위치 부착(결정론 입력): 주체 주소 → 선언부 파일·라인·스니펫.
    loc_map = {e.name: (e.file, e.line, e.source_snippet) for e in entities}
    for f in findings:
        loc = loc_map.get(f.principal)
        if loc:
            f.source_file, f.source_line, f.source_snippet = loc[0], loc[1], loc[2]

    nodes, edges = build_graph(principal_stmts, findings)

    stats = {
        "principals": len(principal_stmts),
        "findings_total": len(findings),
        "confirmed": sum(1 for f in findings if f.tier == "CONFIRMED"),
        "potential": sum(1 for f in findings if f.tier == "POTENTIAL"),
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "chokepoints": sorted({f.principal for f in findings if f.chokepoint}),
        "catalog_version": CATALOG_VERSION,
    }
    inventory = _granted_inventory(
        principal_stmts, {e.name: e.logical for e in _principals}
    )

    return Report(
        repo=repo_name or root,
        graph_nodes=nodes, graph_edges=edges, findings=findings,
        stats=stats, ingestion_manifest=manifest, inventory=inventory,
    )
