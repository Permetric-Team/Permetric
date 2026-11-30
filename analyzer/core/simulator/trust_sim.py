"""역할 위임(sts:AssumeRole) 판정 보조 — 대상 매칭·신뢰정책 평가(순수 함수형).

모든 함수는 3치를 돌려준다.
  YES     코드만으로 성립이 증명됨
  NO      코드만으로 불성립이 증명됨
  UNKNOWN 코드만으로는 판정 불가 → 엔진이 POTENTIAL 로 내린다

판정하지 않는 것(명시적 한계): Condition 의 실제 값, 권한 경계·SCP·세션 정책,
레포 밖에서 만들어진 역할, 역할 path.
"""
from __future__ import annotations

import fnmatch
import re

from ..model import PolicyDoc, Statement
from .policy_sim import action_matches

YES, NO, UNKNOWN = "YES", "NO", "UNKNOWN"
_RANK = {NO: 0, UNKNOWN: 1, YES: 2}

# "${aws_iam_role.app.arn}" / "aws_iam_role.app.arn" — 문자열 전체가 참조식 하나인 경우만.
_REF_RE = re.compile(r"^(?:\$\{)?\s*(aws_[a-z0-9_]+\.[A-Za-z0-9_-]+)(?:\.[a-z_]+)?\s*\}?$")
# arn:aws:iam::<account>:<role|user>/<path/name>  (account 는 리터럴·와일드카드·보간 모두 가능)
_IAM_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(?P<acct>[^:]*):(?P<kind>role|user)/(?P<name>.+)$")
_ROOT_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(?P<acct>[^:]*):root$")
_ACCT_RE = re.compile(r"^\d{12}$")
_CALLER_ACCT_RE = re.compile(r"^\$\{data\.aws_caller_identity\.[A-Za-z0-9_-]+\.account_id\}$")


def best(*states: str) -> str:
    """가장 강한 상태(YES > UNKNOWN > NO)."""
    return max(states, key=_RANK.__getitem__) if states else NO


def ref_address(value: str) -> str:
    """'${aws_iam_role.app.arn}' → 'aws_iam_role.app'. 참조식이 아니면 ''."""
    m = _REF_RE.match(value.strip())
    return m.group(1) if m else ""


def _has_interp(value: str) -> bool:
    return "${" in value


def match_entity_ref(value: str, addr: str, logical: str, kind: str) -> str:
    """정책의 Resource/Principal 문자열 하나가 레포 안의 역할·유저(addr)를 가리키는가.

    kind: 'role' | 'user'. logical 은 리소스의 name 속성(리터럴이 아니면 비교 불가).
    부분 문자열 비교를 하지 않는다 — 'admin' 은 'admin_backup' 과 다른 역할이다.
    """
    v = value.strip()
    ref = ref_address(v)
    if ref:
        return YES if ref == addr else NO
    m = _IAM_ARN_RE.match(v)
    if m:
        if m.group("kind") != kind:
            return NO
        name = m.group("name")
        if _has_interp(name) or _has_interp(logical):
            return UNKNOWN          # 이름이 변수·참조 → 같은 역할인지 알 수 없음
        if "/" in name:
            # path 가 붙은 ARN — 수집 단계가 path 를 읽지 않으므로 이름만 같으면 판정 불가.
            return UNKNOWN if fnmatch.fnmatchcase(logical, name.rsplit("/", 1)[1]) else NO
        return YES if fnmatch.fnmatchcase(logical, name) else NO
    if _has_interp(v):
        return UNKNOWN              # var./local./module. 등 — 무엇을 가리키는지 알 수 없음
    return NO


def resource_matches_role(resources: tuple[str, ...], addr: str, logical: str) -> str:
    """정책 문장의 Resource 목록이 역할(addr)을 포함하는가."""
    states = [YES if r.strip() == "*" else match_entity_ref(r, addr, logical, "role")
              for r in resources]
    return best(*states)


def home_accounts(strings, entities_by_kind: dict[str, set[str]]) -> set[str]:
    """이 레포가 배포되는 계정이라는 '근거가 있는' 계정 ID 집합.

    근거: 레포 안에서 선언한 역할·유저의 이름과 정확히 일치하는 IAM ARN 의 계정 ID.
    (예: 레포에 name="ci-deploy" 역할이 있고 어딘가에 arn:aws:iam::1111…:role/ci-deploy 가 쓰였다)
    근거 없는 계정 ID 는 같은 계정이라고 가정하지 않는다(교차계정 → 판정 불가).
    """
    out: set[str] = set()
    for s in strings:
        m = _IAM_ARN_RE.match(str(s).strip())
        if not m or not _ACCT_RE.match(m.group("acct")):
            continue
        if m.group("name") in entities_by_kind.get(m.group("kind"), set()):
            out.add(m.group("acct"))
    return out


def _principal_matches(p: str, addr: str, logical: str, kind: str, home: set[str]) -> tuple[str, str]:
    """신뢰정책 Principal 값 하나가 호출자를 포함하는가. 반환 (상태, 판정 불가 사유)."""
    v = p.strip()
    if v == "*":
        return YES, ""
    if kind == "service":
        if v == logical:
            return YES, ""
        if _has_interp(v):
            return UNKNOWN, "Service Principal contains an unresolved expression"
        return NO, ""
    acct = ""
    m = _ROOT_ARN_RE.match(v)
    if m:
        acct = m.group("acct")
    elif _ACCT_RE.match(v) or _CALLER_ACCT_RE.match(v):
        acct = v
    if acct:
        if _CALLER_ACCT_RE.match(acct) or acct in home:
            return YES, ""
        return UNKNOWN, f"신뢰정책이 계정 {acct} 전체를 허용 — 이 코드의 배포 계정인지 확인 불가(교차계정 가능)"
    st = match_entity_ref(v, addr, logical, kind)
    if st == UNKNOWN:
        return UNKNOWN, f"신뢰정책 Principal({v})이 호출자인지 코드로 확정 불가"
    return st, ""


def _covers_assume(st: Statement) -> bool:
    if st.not_action:
        # NotAction: 목록에 없는 액션이 대상 → sts:AssumeRole 이 제외돼 있지 않으면 포함.
        return not any(action_matches(a, "sts:AssumeRole") for a in st.actions)
    return any(action_matches(a, "sts:AssumeRole") for a in st.actions)


def trust_allows(doc: PolicyDoc | None, addr: str, logical: str, kind: str,
                 home: set[str]) -> tuple[str, str]:
    """대상 역할의 신뢰정책이 호출자(addr)의 sts:AssumeRole 을 허용하는가.

    반환 (YES|NO|UNKNOWN, 사유). 서비스 주체만 허용하는 신뢰정책은 NO 다.
    Deny 가 호출자와 겹치면 Allow/Deny 우선순위를 증명하지 않고 UNKNOWN 으로 내린다
    (rules._apply_deny 와 같은 보수적 강등).
    """
    if doc is None or not doc.raw_ok:
        return UNKNOWN, "대상 역할의 신뢰정책을 해석하지 못함(변수·동적 표현식)"
    allow, why = NO, ""
    deny_why = ""
    for st in doc.statements:
        if not _covers_assume(st):
            continue
        if st.not_principal:
            state, reason = UNKNOWN, "신뢰정책에 NotPrincipal 사용(여집합 — 판정 불가)"
        else:
            state, reason = NO, ""
            principals = (st.service_principals
                          if kind == "service" and st.service_principals is not None
                          else st.principals)
            for p in principals:
                s, r = _principal_matches(p, addr, logical, kind, home)
                if _RANK[s] > _RANK[state]:
                    state, reason = s, r
        if state == NO:
            continue
        if st.effect == "Deny":
            deny_why = "대상 역할의 신뢰정책에 호출자와 겹치는 Deny 문장 존재"
            continue
        if st.effect != "Allow":
            continue
        if state == YES and (st.has_condition or st.not_action):
            state, reason = UNKNOWN, "신뢰정책에 Condition/NotAction 존재(판정 불가)"
        if _RANK[state] > _RANK[allow]:
            allow, why = state, reason
    if allow == NO:
        return NO, "대상 역할의 신뢰정책이 호출자를 허용하지 않음"
    if deny_why:
        return UNKNOWN, deny_why + " — Allow/Deny 우선순위는 판정하지 않음(보수적 강등)"
    return allow, why
