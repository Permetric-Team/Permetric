"""로컬 정책 시뮬레이터 — 심볼릭 액션 매칭(순수 함수형).

와일드카드(`*`, `iam:*`)를 노드 폭발 없이 매칭한다. 조건/NotX는 3치(판정 불가)로.
"""
from __future__ import annotations

import fnmatch

from ..model import Statement


def action_matches(pattern: str, action: str) -> bool:
    """IAM 액션 와일드카드 매칭. 예: iam:* ⊇ iam:PassRole, * ⊇ 모든 액션."""
    p = pattern.strip()
    a = action.strip()
    if p == "*":
        return True
    # 서비스 프리픽스까지 케이스 무시(AWS 액션은 대소문자 무시)
    return fnmatch.fnmatch(a.lower(), p.lower())


def covers_any(actions: tuple[str, ...], targets: tuple[str, ...]) -> list[str]:
    """정책 액션 집합이 target 액션 중 어떤 것을 커버하는지."""
    hit = []
    for t in targets:
        for p in actions:
            if action_matches(p, t):
                hit.append(t)
                break
    return sorted(set(hit))


def resource_is_wildcard(resources: tuple[str, ...]) -> bool:
    return any(r == "*" for r in resources)


def stmt_allows_target(st: Statement, targets: tuple[str, ...]) -> tuple[bool, list[str]]:
    """문장이 Allow이고 target 액션을 커버하면 (True, 커버된 액션).

    NotAction은 '해당 액션을 제외한 전부 허용'이라 사실상 대부분을 커버 → 보수적으로 매치 처리.
    """
    if st.effect != "Allow":
        return (False, [])
    if st.not_action:
        # NotAction: 명시된 것 외 전부 허용 → target이 목록에 없으면 커버됨(보수적)
        covered = [t for t in targets
                   if not any(action_matches(pattern, t) for pattern in st.actions)]
        return (bool(covered), sorted(covered))
    hit = covers_any(st.actions, targets)
    return (bool(hit), hit)
