"""용어·화면 설명 + 수정 안내(ADR D-28 v5 §3.5, §4.2).

`glossary.yaml`·`views.yaml`은 **선택 자산**이다:
  있으면  → 빠르게 답한다
  없으면  → E2(제품 소스)로 폴백한다

이 구분이 중요하다. 두 파일을 '지식의 경계'로 두면 결국 화이트리스트가 되어
빠뜨린 용어가 실패가 된다. 캐시로 격하하고 폴백을 두면 빠뜨린 항목이
**'조금 느린 답'**이 될 뿐이다(ADR §1.1의 3차 폐기).

`get_fix_guidance`는 "코드 어떻게 고쳐?"의 답이며, 분석 모드에 따라
답할 수 있는 구체성이 달라진다는 사실을 정직하게 노출한다.

불변식:
  - 판정을 읽기만 한다.
  - 조치 내용은 **등록된 것만** 담는다. 지어낸 정책은 인프라를 망가뜨린다(G7).
  - 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

import os
from typing import Any

import yaml

from ..core.detection import catalog
from ..core.simulator.policy_sim import covers_any
from ..evidence.attach import KB as RULE_KB
from .chat_normalize import norm_key

_HERE = os.path.dirname(os.path.abspath(__file__))
_GLOSSARY_PATH = os.path.join(_HERE, "glossary.yaml")
_VIEWS_PATH = os.path.join(_HERE, "views.yaml")

#: 고위험 액션 집합 — policy_sim 으로 현재 정책이 무엇을 커버하는지 계산한다.
#: 카탈로그는 버전 핀이 고정돼 있어 결정론이 유지된다.
HIGH_RISK_ACTIONS: tuple[str, ...] = tuple(
    sorted(
        set(catalog.PASSROLE)
        | set(catalog.POLICY_TAMPER)
        | set(catalog.CRED_THEFT)
        | set(catalog.TRUST_TAMPER)
    )
)


def _load(path: str, key: str) -> dict[str, Any]:
    """자산이 없어도 실패하지 않는다 — 폴백이 존재하기 때문이다."""
    try:
        with open(path, encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return {}
    value = raw.get(key)
    return value if isinstance(value, dict) else {}


def load_glossary() -> dict[str, Any]:
    return _load(_GLOSSARY_PATH, "terms")


def load_views() -> dict[str, Any]:
    return _load(_VIEWS_PATH, "views")


def _lookup(table: dict[str, Any], needle: str) -> tuple[str, Any] | None:
    """정규화 일치 — 표기 변형을 흡수한다(coverage_level == coverageLevel)."""
    key = norm_key(needle)
    if not key:
        return None
    for name, entry in table.items():
        if norm_key(name) == key:
            return name, entry
    # 값 이름으로도 찾는다("CONFIRMED" → tier 의 values 안)
    for name, entry in table.items():
        for value in (entry or {}).get("values") or []:
            if norm_key(str(value.get("value"))) == key:
                return name, entry
    return None


# ─────────────────────────────────────────────────────────────
# 용어
# ─────────────────────────────────────────────────────────────


def explain_term(term: str, *, search_docs: Any = None) -> dict[str, Any]:
    """용어 설명. 캐시 우선, 미스 시 E2 폴백.

    `exhaustive` 는 캐시 적중 시 True(정적 정의), 폴백 시 False(검색)다.
    """
    if not isinstance(term, str) or not term.strip():
        return {"error": "EMPTY_TERM", "detail": "용어가 비어 있습니다",
                "exhaustive": False}

    hit = _lookup(load_glossary(), term)
    if hit:
        name, entry = hit
        return {
            "term": name,
            "matched": term,
            "found": True,
            "source": "glossary",
            **{k: v for k, v in (entry or {}).items()},
            # 정밀한 인용이 필요하면 이 경로를 read_source 로 읽어 근거로 쓴다.
            "verifyWith": (entry or {}).get("sourceHint"),
            "exhaustive": True,
        }

    # 캐시 미스 — 실패가 아니라 폴백이다(ADR §3.5).
    fallback: dict[str, Any] = {"items": []}
    if callable(search_docs):
        fallback = search_docs(term, limit=5) or {"items": []}

    return {
        "term": term,
        "found": False,
        "source": "e2-fallback",
        "noteKo": (
            "용어 사전에 없어 제품 소스에서 찾았습니다. "
            "정의가 명확하지 않으면 그렇다고 말해야 합니다."
        ),
        "sources": fallback.get("items", []),
        "exhaustive": False,
    }


def list_terms() -> dict[str, Any]:
    glossary = load_glossary()
    return {
        "terms": sorted(glossary),
        "total": len(glossary),
        "noteKo": "이 목록은 캐시일 뿐이며 여기 없는 용어도 E2로 답할 수 있습니다.",
        "exhaustive": False,
    }


# ─────────────────────────────────────────────────────────────
# 화면
# ─────────────────────────────────────────────────────────────


def explain_view(
    view_id: str,
    element: str | None = None,
    *,
    search_docs: Any = None,
) -> dict[str, Any]:
    """화면 읽는 법. 캐시 우선, 미스 시 E2 폴백.

    시각 문법은 `graph.tsx` 스타일 코드에만 존재하므로, 캐시가 없으면
    그 파일을 근거로 삼아야 한다. 캐시와 소스가 어긋나면 **화면과 다른 설명**을
    하게 되며 이는 사실상 할루시네이션이다(ADR §16).
    """
    views = load_views()
    hit = _lookup(views, str(view_id or ""))

    if not hit:
        fallback: dict[str, Any] = {"items": []}
        if callable(search_docs):
            fallback = search_docs(f"{view_id} 화면 색 모양 범례", limit=5) or {"items": []}
        return {
            "viewId": view_id,
            "found": False,
            "source": "e2-fallback",
            "knownViews": sorted(views),
            "sources": fallback.get("items", []),
            "exhaustive": False,
        }

    name, entry = hit
    legend = list((entry or {}).get("legend") or [])

    if element:
        key = norm_key(element)
        legend = [
            item for item in legend
            if key in norm_key(str(item.get("element", "")))
            or key in norm_key(str(item.get("meansKo", "")))
            or key in norm_key(str(item.get("detailKo", "")))
        ] or legend

    return {
        "viewId": name,
        "found": True,
        "source": "views-cache",
        "nameKo": (entry or {}).get("nameKo"),
        "purposeKo": (entry or {}).get("purposeKo"),
        "easyKo": (entry or {}).get("easyKo"),
        "legend": legend,
        "howToReadKo": (entry or {}).get("howToReadKo") or [],
        "severityColors": (entry or {}).get("severityColors"),
        "relatedTerms": (entry or {}).get("relatedTerms") or [],
        # 캐시가 소스와 어긋날 수 있으므로 대조 경로를 함께 준다.
        "verifyWith": (entry or {}).get("sourceHint"),
        "exhaustive": True,
    }


# ─────────────────────────────────────────────────────────────
# 수정 안내
# ─────────────────────────────────────────────────────────────


def _observed_actions(analysis: dict[str, Any], principal: str) -> list[str] | None:
    """RUNTIME 분석의 관측된 사용 액션. STATIC 이면 None.

    None 과 빈 리스트는 다르다 — None 은 '알 수 없음', []는 '관측 기간 내 미사용'.
    이 구분이 무너지면 "쓰지 않는 권한"이라고 잘못 단정하게 된다.
    """
    unused = analysis.get("unusedPermissions")
    usage = analysis.get("usage")
    if not isinstance(unused, list) and not isinstance(usage, dict):
        return None

    key = norm_key(principal)
    observed: list[str] = []
    for item in unused or []:
        if not isinstance(item, dict):
            continue
        owner = norm_key(str(item.get("principal") or item.get("role") or ""))
        if owner and owner != key:
            continue
        if str(item.get("state") or "").upper() == "USED":
            action = str(item.get("permission") or item.get("action") or "")
            if action and action not in observed:
                observed.append(action)
    return sorted(observed)


def get_fix_guidance(
    analysis: dict[str, Any],
    finding: dict[str, Any],
) -> dict[str, Any]:
    """"코드 어떻게 고쳐?"의 답. `exhaustive: True`.

    **모드에 따라 답할 수 있는 구체성이 다르다**(ADR §4.2):

      L1 방향    "와일드카드를 필요한 액션으로 좁히세요"      항상
      L2 템플릿   Terraform 스니펫(플레이스홀더 유지)         항상
      L3 맞춤    "실제 쓴 액션은 이 둘뿐입니다"             RUNTIME 모드만

    STATIC 에서 L3 를 말할 수 없는 것은 정책 문제가 아니라 **근거 부재**다.
    실제로 필요한 액션 정보가 어디에도 없으므로, 지어내면 그것은 정의상
    근거 없는 주장이다. 검증으로 풀리는 문제가 아니다.

    제품 정책 D-13 유지: 코드를 직접 수정하지 않는다. 무엇을 남기면 되는지
    데이터로 알려주는 것은 읽기전용 권고 범위 안이다.
    """
    rule = str(finding.get("rule") or "")
    kb = RULE_KB.get(rule) if isinstance(RULE_KB.get(rule), dict) else {}
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}

    actions = tuple(str(a) for a in (finding.get("actions") or []))
    matched_high_risk = covers_any(actions, HIGH_RISK_ACTIONS) if actions else []

    principal = str(finding.get("principal") or "")
    observed = _observed_actions(analysis, principal)

    template = str((kb or {}).get("suggested_fix") or "")
    has_placeholder = "예시" in template

    if observed is None:
        confidence = "TEMPLATE_ONLY"
        caveats = [
            "런타임 사용 이력이 없어 어떤 액션을 남겨야 하는지는 이 분석만으로 "
            "확정할 수 없습니다. CloudTrail 로그를 올리면 실제 사용한 액션만 "
            "추려서 알려드릴 수 있습니다.",
        ]
        narrowed = None
    else:
        confidence = "OBSERVED"
        caveats = [
            "관측 기간 기준입니다. 분기·연간 배치처럼 드문 작업은 누락될 수 있습니다.",
        ]
        narrowed = observed

    return {
        "findingId": finding.get("id") or finding.get("findingId"),
        "rule": rule,
        "file": finding.get("source_file") or finding.get("file"),
        "line": finding.get("source_line") or finding.get("lineNo"),
        "principal": principal,
        "codeSnippet": finding.get("source_snippet"),
        "currentActions": list(actions),
        "currentResources": list(finding.get("resources") or []),
        # policy_sim 심볼릭 매칭 — 현재 정책이 실제로 커버하는 고위험 액션
        "matchedHighRisk": matched_high_risk,
        "observedActions": observed,
        "narrowedCandidate": narrowed,
        "directionKo": str(
            evidence.get("remediation_ko")
            or evidence.get("remediationKo")
            or (kb or {}).get("remediation")
            or ""
        ),
        "template": template,
        "templateHasPlaceholder": has_placeholder,
        "confidence": confidence,
        "caveats": caveats,
        # 시뮬레이션은 판정 재계산이 아니다. "이제 안전합니다"라고 말하지 않는다.
        "nextStepKo": "수정한 뒤 다시 분석을 실행해 결과를 확인하세요.",
        "policyNoteKo": "이 도구는 코드를 직접 수정하지 않습니다(D-13).",
        "exhaustive": True,
    }


def simulate_narrowing(
    current_actions: list[str],
    proposed_actions: list[str],
) -> dict[str, Any]:
    """액션을 좁혔을 때 고위험 커버리지가 어떻게 변하는지. `exhaustive: True`.

    `policy_sim` 의 순수 함수만 사용한다(읽기 전용 호출). **판정 재계산이
    아니므로** "몇 건 줄어든다"고 말하지 않고 액션 커버리지까지만 답한다.
    """
    current = tuple(str(a) for a in (current_actions or []))
    proposed = tuple(str(a) for a in (proposed_actions or []))
    return {
        "current": {
            "actions": list(current),
            "coversHighRisk": covers_any(current, HIGH_RISK_ACTIONS) if current else [],
        },
        "proposed": {
            "actions": list(proposed),
            "coversHighRisk": covers_any(proposed, HIGH_RISK_ACTIONS) if proposed else [],
        },
        "noteKo": (
            "액션 커버리지 기준의 심볼릭 분석입니다. 판정 재계산이 아니므로 "
            "최종 확인은 재분석이 필요합니다."
        ),
        "exhaustive": True,
    }
