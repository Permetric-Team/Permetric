"""결정론 집계 실행기 — 전수 조사(ADR D-28 v5 §3.2, §4.3).

왜 검색이 아니라 집계인가:
  "몇 건이야", "요약해줘", "위험한 거 뭐 있어"는 top-k 유사도로 답할 수 있는
  종류가 아니다. 전체 결과집합을 훑고 세어야 한다. v1은 이 경로가 없어
  `"분석 결과 알려줘"`가 토큰 0개로 폐기됐다.

`exhaustive: True` 의 의미:
  이 모듈의 산출물은 **전수 조사**다. 따라서 "S3 위반 없습니다" 같은
  부재 주장의 근거로 쓸 수 있다(검증 게이트 G6). 반면 `search_findings`는
  top-k라 `exhaustive: False`이며 부재 근거가 될 수 없다.

`universe` 가 왜 필요한가:
  counts에 없다는 사실만으로는 두 상황을 구분할 수 없다.
    universe에 있음 → "검사했으나 위반 없음"      (ABSENCE_CONFIRMED)
    universe에 없음 → "그건 검사 대상이 아님"     (OUT_OF_SCOPE)
  이 구분 없이 "없습니다"라고 말하면 **검사조차 하지 않은 것을 안전하다고
  보고하는 것**이 된다. 보안 도구에서 가장 위험한 거짓말이다.

불변식:
  - 판정을 읽기만 한다. severity·tier를 만들거나 바꾸지 않는다.
  - 우선순위 정렬은 **고정 키**로 코드가 계산한다. LLM이 매기면 새 판정이 된다.
  - 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from ..evidence.attach import KB as RULE_KB

#: 판정 엔진이 산출하는 심각도 전 범위(analyzer/core/model.py Severity).
SEVERITY_UNIVERSE: tuple[str, ...] = ("critical", "high", "medium", "low")

#: 판정 등급 전 범위(analyzer/core/model.py Tier).
TIER_UNIVERSE: tuple[str, ...] = ("CONFIRMED", "POTENTIAL")

#: 심각도 정렬 순위(작을수록 시급).
_SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITY_UNIVERSE)}

#: 등급 정렬 순위 — 증명된 위험을 먼저.
_TIER_RANK = {"CONFIRMED": 0, "POTENTIAL": 1}

#: 조치 계획 정렬 키. **이 순서가 곧 우선순위 근거**이며 사용자에게 공개된다.
PLAN_SORT_KEYS: tuple[str, ...] = (
    "severity",
    "tier",
    "chokepoint",
    "blastRadius",
    "removalPriority",
    "findingId",
)

DIMENSIONS: tuple[str, ...] = (
    "severity",
    "rule",
    "tier",
    "principal",
    "file",
    "ismsp_status",
)


def _findings(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """Python analyzer 원본과 NestJS 응답을 모두 받는다."""
    for key in ("findings", "threats"):
        value = analysis.get(key)
        if isinstance(value, list):
            return [f for f in value if isinstance(f, dict)]
    return []


def _severity_of(finding: dict[str, Any]) -> str:
    raw = finding.get("severity") or finding.get("riskLevel") or ""
    return str(raw).lower()


def _rule_of(finding: dict[str, Any]) -> str:
    return str(
        finding.get("rule")
        or finding.get("ruleId")
        or finding.get("riskType")
        or ""
    )


def _finding_id(finding: dict[str, Any]) -> str:
    return str(finding.get("id") or finding.get("findingId") or "")


def title_of(finding: dict[str, Any]) -> str:
    """항목 제목.

    ⚠ 키가 계층마다 다르다. 파이썬 엔진은 `title`, NestJS `listFindings()` 는
    **`summary`** 로 내보낸다. `summary` 를 빠뜨렸더니 실제 화면에서
    "제일 먼저 볼 건 [빈칸] 예요." 가 나갔다 — 픽스처는 `titleKo` 를 쓰고
    있어서 시험으로는 잡히지 않았다.

    마지막 폴백은 규칙 ID 다. 제목이 없다고 문장에 구멍을 내는 것보다
    "ADMIN-WILDCARD" 라고 말하는 편이 낫다.
    """
    for key in ("titleKo", "title", "summary", "nameKo", "name"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return _rule_of(finding)


def location_of(finding: dict[str, Any]) -> str:
    """`파일:줄` 위치. 없으면 빈 문자열."""
    path = finding.get("source_file") or finding.get("file") or ""
    line = finding.get("source_line") or finding.get("lineNo") or finding.get("line")
    if not path:
        return ""
    return f"{path}:{line}" if line else str(path)


def rule_universe() -> tuple[str, ...]:
    """검사 가능한 규칙 전체.

    정적 KB(`evidence/attach.py`)가 단일 원천이다. 판정 엔진이 산출할 수 있는
    규칙과 여기가 어긋나면 부재 판정이 틀리므로, KB를 기준으로 삼는다.
    """
    return tuple(sorted(RULE_KB.keys()))


# ─────────────────────────────────────────────────────────────
# 집계
# ─────────────────────────────────────────────────────────────


def aggregate(
    analysis: dict[str, Any],
    dimension: str,
    *,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """차원별 전수 집계. `exhaustive: True`.

    반환의 `universe`는 "검사 가능했던 전체"이며, `counts`와의 차집합이
    **"검사했으나 발견되지 않음"**이다. 이것이 부재 증명의 재료다.
    """
    if dimension not in DIMENSIONS:
        return {
            "dimension": dimension,
            "error": "UNKNOWN_DIMENSION",
            "supported": list(DIMENSIONS),
            "counts": {},
            "universe": [],
            "total": 0,
            "exhaustive": True,
        }

    items = _apply_filters(_findings(analysis), filters)

    if dimension == "ismsp_status":
        return _aggregate_ismsp(analysis)

    extractors = {
        "severity": _severity_of,
        "rule": _rule_of,
        "tier": lambda f: str(f.get("tier") or ""),
        "principal": lambda f: str(f.get("principal") or ""),
        "file": lambda f: str(f.get("source_file") or f.get("file") or ""),
    }
    universes: dict[str, tuple[str, ...]] = {
        "severity": SEVERITY_UNIVERSE,
        "rule": rule_universe(),
        "tier": TIER_UNIVERSE,
    }

    extract = extractors[dimension]
    counts = Counter(extract(f) for f in items if extract(f))

    # principal·file은 사전에 정해진 전체 집합이 없다(레포마다 다름).
    # 관측된 값 자체가 universe이며, 이 경우 부재 판정에 쓸 수 없음을 명시한다.
    universe = universes.get(dimension)
    universe_known = universe is not None

    return {
        "dimension": dimension,
        "counts": dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "universe": list(universe) if universe_known else sorted(counts),
        "universeKnown": universe_known,
        "notFound": (
            [u for u in universe if u not in counts] if universe_known else []
        ),
        "total": sum(counts.values()),
        "filters": dict(filters or {}),
        "exhaustive": True,
    }


def _aggregate_ismsp(analysis: dict[str, Any]) -> dict[str, Any]:
    """ISMS-P 통제별 판정 상태 집계.

    coverageLevel을 함께 센다. "14개 검사했다"는 과장이기 때문이다 —
    자동 판정되는 것은 FULL 항목뿐이고, REFERENCE_ONLY는 참고 신호일 뿐
    판정 대상이 아니다(analyzer/ismsp/rag.py D-5·D-6).
    """
    ismsp = analysis.get("ismsp")
    controls = []
    if isinstance(ismsp, dict) and isinstance(ismsp.get("controls"), list):
        controls = [c for c in ismsp["controls"] if isinstance(c, dict)]

    status = Counter(str(c.get("status") or "") for c in controls if c.get("status"))
    coverage = Counter(
        str(c.get("coverageLevel") or "") for c in controls if c.get("coverageLevel")
    )

    return {
        "dimension": "ismsp_status",
        # 프레임워크 이름을 반환값에 **명시한다.** 사람은 "ISMS-P" 라고
        # 부르는데 반환값에는 `ismsp_status` 밖에 없어서, 그 이름을 쓴 문장이
        # G1(인용 무결성)에 막혔다. 게이트를 푸는 대신 근거가 그 이름을
        # 갖게 하는 것이 옳다 — 도구는 실제로 그것을 알고 있다.
        "framework": "ISMS-P",
        "counts": dict(sorted(status.items())),
        "byCoverageLevel": dict(sorted(coverage.items())),
        "universe": ["SATISFIED", "NEEDS_REVIEW", "INSUFFICIENT_EVIDENCE"],
        "universeKnown": True,
        "notFound": [],
        "total": len(controls),
        "exhaustive": True,
    }


def _apply_filters(
    items: list[dict[str, Any]],
    filters: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """필터는 집계 범위를 좁힌다. 좁혔다는 사실은 호출자가 반드시 명시해야 한다.

    부분 집계를 전체처럼 말하는 것은 사실상 허위 진술이다(ADR 시스템 규칙 11).
    """
    if not filters:
        return items

    out = items
    if severity := filters.get("severity"):
        wanted = {str(s).lower() for s in severity}
        out = [f for f in out if _severity_of(f) in wanted]
    if tier := filters.get("tier"):
        wanted = {str(t) for t in tier}
        out = [f for f in out if str(f.get("tier")) in wanted]
    if rule := filters.get("rule"):
        wanted = {str(r) for r in rule}
        out = [f for f in out if _rule_of(f) in wanted]
    return out


# ─────────────────────────────────────────────────────────────
# 개요
# ─────────────────────────────────────────────────────────────


def analysis_overview(analysis: dict[str, Any]) -> dict[str, Any]:
    """막혔을 때의 안전한 기본값. 어떤 상황에서도 결과를 반환한다.

    응답 사다리 L6(메타 응답)의 '인접 사실'이 이 함수의 산출물이다.
    L6가 실패할 수 없는 이유가 여기 있다(ADR §5.1).
    """
    items = _findings(analysis)
    severity = Counter(_severity_of(f) for f in items if _severity_of(f))
    tier = Counter(str(f.get("tier") or "") for f in items if f.get("tier"))
    rules = Counter(_rule_of(f) for f in items if _rule_of(f))

    graph = analysis.get("graph") if isinstance(analysis.get("graph"), dict) else {}
    ismsp = analysis.get("ismsp") if isinstance(analysis.get("ismsp"), dict) else {}
    controls = [c for c in (ismsp.get("controls") or []) if isinstance(c, dict)]

    return {
        "repo": str(analysis.get("repo") or ""),
        "schema": analysis.get("schema"),
        "totalFindings": len(items),
        "bySeverity": {s: severity.get(s, 0) for s in SEVERITY_UNIVERSE},
        "byTier": {t: tier.get(t, 0) for t in TIER_UNIVERSE},
        "rulesTriggered": dict(sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))),
        "ruleUniverse": list(rule_universe()),
        "rulesClean": [r for r in rule_universe() if r not in rules],
        "graphNodes": len(graph.get("nodes") or []),
        "graphEdges": len(graph.get("edges") or []),
        "graphPaths": len(graph.get("paths") or []),
        "ismspControls": len(controls),
        "ismspNeedsReview": sum(
            1 for c in controls if str(c.get("status")) == "NEEDS_REVIEW"
        ),
        "stats": analysis.get("stats") or {},
        "exhaustive": True,
    }


# ─────────────────────────────────────────────────────────────
# 조치 계획
# ─────────────────────────────────────────────────────────────


def _plan_sort_key(finding: dict[str, Any]) -> tuple:
    """고정 정렬 키. **LLM이 우선순위를 매기면 새로운 판정이 되어 불변식 위반이다.**

    데이터가 없는 항목은 최하위로 밀되 순서는 결정론을 유지한다.
    """
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    blast = evidence.get("blastRadius")
    blast_size = 0
    if isinstance(blast, dict):
        blast_size = int(blast.get("resources") or 0)
    elif isinstance(blast, (int, float)):
        blast_size = int(blast)

    removal = str(finding.get("removalPriority") or evidence.get("removalPriority") or "")
    removal_rank = {
        "CRITICAL_REMOVE": 0, "SCOPE_DOWN": 1, "REVIEW": 2, "KEEP": 3,
    }.get(removal, 4)

    return (
        _SEVERITY_RANK.get(_severity_of(finding), len(SEVERITY_UNIVERSE)),
        _TIER_RANK.get(str(finding.get("tier")), len(TIER_UNIVERSE)),
        0 if finding.get("chokepoint") else 1,
        -blast_size,
        removal_rank,
        _finding_id(finding),
    )


def _rationale(finding: dict[str, Any]) -> str:
    """정렬 근거를 사람이 읽을 수 있게. 이 문장도 결정론적으로 생성된다."""
    parts = [
        _severity_of(finding).upper() or "?",
        str(finding.get("tier") or "?"),
    ]
    if finding.get("chokepoint"):
        parts.append("차단 지점")
    return " · ".join(p for p in parts if p)


def remediation_plan(
    analysis: dict[str, Any],
    *,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """조치 계획 — "뭘 고쳐야 해?"의 답. `exhaustive: True`.

    조치 내용은 **등록된 remediation만** 담는다. 없으면 없다고 표시한다.
    LLM이 지어낸 IAM 정책을 사용자가 붙여넣으면 인프라가 망가지므로,
    조치는 `GENERAL` 통로를 쓰지 않는다(검증 게이트 G7).
    """
    items = _apply_filters(_findings(analysis), filters)
    ordered = sorted(items, key=_plan_sort_key)

    steps: list[dict[str, Any]] = []
    for order, finding in enumerate(ordered, start=1):
        evidence = (
            finding.get("evidence")
            if isinstance(finding.get("evidence"), dict)
            else {}
        )
        rule = _rule_of(finding)
        kb = RULE_KB.get(rule, {}) if isinstance(RULE_KB.get(rule), dict) else {}

        mitigation = str(
            evidence.get("remediation_ko")
            or evidence.get("remediationKo")
            or kb.get("remediation")
            or ""
        )
        suggested = str(kb.get("suggested_fix") or "")

        steps.append(
            {
                "order": order,
                "findingId": _finding_id(finding),
                "rule": rule,
                "titleKo": title_of(finding),
                "location": location_of(finding),
                "severity": _severity_of(finding),
                "tier": finding.get("tier"),
                "file": finding.get("source_file") or finding.get("file"),
                "line": finding.get("source_line") or finding.get("lineNo"),
                "principal": finding.get("principal"),
                "chokepoint": bool(finding.get("chokepoint")),
                "remediationAvailable": bool(mitigation),
                "mitigation": mitigation,
                "suggestedFixTemplate": suggested,
                # 템플릿은 플레이스홀더를 포함한다. RUNTIME 관측 데이터가 있어야
                # 이 레포에 맞는 실제 액션 목록으로 채울 수 있다(ADR §4.2 L3).
                "templateHasPlaceholder": "예시" in suggested,
                "rationaleKo": _rationale(finding),
            }
        )

    without = sum(1 for s in steps if not s["remediationAvailable"])
    return {
        "steps": steps,
        "totalSteps": len(steps),
        "withRemediation": len(steps) - without,
        # 조치 방법이 없는 항목을 숨기면 계획이 완전한 것처럼 오해된다.
        "withoutRemediation": without,
        "sortKeys": list(PLAN_SORT_KEYS),
        "filters": dict(filters or {}),
        "exhaustive": True,
    }


def top_findings(
    analysis: dict[str, Any],
    *,
    limit: int = 5,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """가장 시급한 N건. 정렬은 조치 계획과 동일한 고정 키를 쓴다.

    `exhaustive` 는 **잘렸는지에 따라 달라진다.**

    `limit` 때문에 목록이 잘렸다면 이것은 전수조사가 아니다. 그런데도
    `exhaustive: True` 로 내보내면 "상위 5건 외에는 위반이 없습니다" 같은
    부재 주장이 G6 를 통과한다 — 보지도 않은 6번째 항목을 안전하다고
    보고하는 것이다. 보안 도구에서 가장 위험한 거짓이 정확히 이것이다.

    반대로 전체가 `limit` 안에 들어왔다면 그것은 실제로 전수다.
    """
    items = _apply_filters(_findings(analysis), filters)
    ordered = sorted(items, key=_plan_sort_key)[:limit]
    return {
        "items": [
            {
                "findingId": _finding_id(f),
                "rule": _rule_of(f),
                "titleKo": title_of(f),
                "location": location_of(f),
                "severity": _severity_of(f),
                "tier": f.get("tier"),
                "principal": f.get("principal"),
                "file": f.get("source_file") or f.get("file"),
                "chokepoint": bool(f.get("chokepoint")),
            }
            for f in ordered
        ],
        "limit": limit,
        "totalAvailable": len(items),
        "truncated": len(ordered) < len(items),
        "sortKeys": list(PLAN_SORT_KEYS),
        "filters": dict(filters or {}),
        # 잘리지 않았을 때만 전수다. 위 docstring 참고.
        "exhaustive": len(ordered) == len(items),
    }
