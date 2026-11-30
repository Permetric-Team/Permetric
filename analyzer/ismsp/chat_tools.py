"""도구 카탈로그 — 에이전트가 호출하는 유일한 근거 창구(ADR D-28 v5 §3).

설계 원칙:
  1. 결정론 엔진의 산출물만 반환한다. 새 판정을 만들지 않는다.
  2. 모든 항목에 안정적 ID를 붙인다. 이것이 인용 단위다.
  3. 빈 결과도 구조화해 반환한다. 부재 증명의 재료다.
  4. **예외를 던지지 않는다.** 실패도 구조화된 결과로 반환해 에이전트가
     다른 각도로 재시도할 수 있게 한다.
  5. `exhaustive` 플래그 필수.

`exhaustive` 규약(가장 중요):
  True  전수 조사 → "없습니다"의 근거로 **사용 가능**
  False 표본·top-k → 부재 근거로 **사용 불가**

  `search_*`가 0건이라고 "없다"고 말할 수 없다. 검사조차 하지 않은 것을
  안전하다고 보고하는 것이 보안 도구에서 가장 위험한 거짓말이기 때문이다.
  검증 게이트 G6이 이를 강제한다.
"""
from __future__ import annotations

import os
from typing import Any, Callable

import yaml

from . import chat_aggregate as agg
from . import chat_explain as _explain
from . import chat_source as _src
from .chat_index import build_static_docs
from .chat_normalize import norm_key
from .chat_retrieve import Retriever, search_findings as _search_tool

_YAML_PATH = os.path.join(os.path.dirname(__file__), "isms_p_2023.yaml")


def _err(code: str, detail: str, **extra: Any) -> dict[str, Any]:
    """구조화 오류 — 예외 대신 이것을 반환한다."""
    return {"error": code, "detail": detail, "exhaustive": False, **extra}


def _findings(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ("findings", "threats"):
        value = analysis.get(key)
        if isinstance(value, list):
            return [f for f in value if isinstance(f, dict)]
    return []


# ─────────────────────────────────────────────────────────────
# E1 — 분석 결과 조회
# ─────────────────────────────────────────────────────────────


def get_analysis_overview(ctx: ToolContext) -> dict[str, Any]:
    """분석 메타 + 총계. 막혔을 때의 안전한 기본값.

    응답 사다리 L6(메타 응답)의 '인접 사실'이 이 도구의 산출물이며,
    어떤 상황에서도 결과를 반환하므로 **L6는 실패할 수 없다**(ADR §5.1).
    """
    return agg.analysis_overview(ctx.analysis)


def search_findings(ctx: ToolContext, query: str, limit: int = 20) -> dict[str, Any]:
    """하이브리드 검색. `exhaustive: False` — 부재 근거로 쓸 수 없다."""
    if not isinstance(query, str) or not query.strip():
        return _err("EMPTY_QUERY", "검색어가 비어 있습니다", items=[], totalMatched=0)
    return _search_tool(ctx.retriever, query, limit=max(1, min(int(limit or 20), 50)))


def get_finding(ctx: ToolContext, findingId: str) -> dict[str, Any]:
    """finding 상세 — 코드 위치·판정 근거·증거. `exhaustive: True`."""
    key = norm_key(str(findingId or ""))
    for finding in _findings(ctx.analysis):
        if norm_key(str(finding.get("id") or finding.get("findingId") or "")) == key:
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            return {
                "findingId": finding.get("id") or finding.get("findingId"),
                "rule": finding.get("rule"),
                "titleKo": agg.title_of(finding),
                "location": agg.location_of(finding),
                "severity": str(finding.get("severity") or "").lower(),
                "tier": finding.get("tier"),
                "reasonPotential": finding.get("reason_potential") or "",
                "principal": finding.get("principal"),
                "actions": list(finding.get("actions") or []),
                "resources": list(finding.get("resources") or []),
                "chokepoint": bool(finding.get("chokepoint")),
                "file": finding.get("source_file") or finding.get("file"),
                "line": finding.get("source_line") or finding.get("lineNo"),
                "codeSnippet": finding.get("source_snippet"),
                "decisionTrace": finding.get("decision_trace") or [],
                "evidence": {
                    "standard": evidence.get("standard"),
                    "technique": evidence.get("technique"),
                    "explainKo": evidence.get("explain_ko") or evidence.get("explanationKo"),
                    "remediationKo": evidence.get("remediation_ko") or evidence.get("remediationKo"),
                    "refs": evidence.get("refs") or [],
                    "source": evidence.get("source"),
                },
                "exhaustive": True,
            }
    return _err(
        "FINDING_NOT_FOUND",
        f"{findingId} 에 해당하는 항목이 없습니다",
        knownIds=[f.get("id") or f.get("findingId") for f in _findings(ctx.analysis)],
    )


def aggregate(
    ctx: ToolContext,
    dimension: str,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """차원별 전수 집계. `exhaustive: True` — 부재 근거로 사용 가능.

    `universe` − `counts` = "검사했으나 발견되지 않음"(ABSENCE_CONFIRMED).
    `universeKnown: False`(principal·file)면 부재 근거로 쓸 수 없다.
    """
    return agg.aggregate(ctx.analysis, str(dimension or ""), filters=filters)


def top_findings(
    ctx: ToolContext,
    limit: int = 5,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """가장 시급한 N건. 정렬은 고정 키 — LLM이 순위를 만들지 않는다."""
    return agg.top_findings(ctx.analysis, limit=max(1, min(int(limit or 5), 50)), filters=filters)


def get_remediation(ctx: ToolContext, findingId: str) -> dict[str, Any]:
    """개별 조치 방법. `exhaustive: True`.

    `available: False`면 **"등록된 조치 방법이 없습니다"라고 확정적으로 말한다.**
    지어내는 것보다 낫고, 그 진술 자체가 검증 가능하다(게이트 G7).
    """
    detail = get_finding(ctx, findingId)
    if detail.get("error"):
        return detail

    evidence = detail.get("evidence") or {}
    rule = str(detail.get("rule") or "")
    kb = agg.RULE_KB.get(rule) if isinstance(agg.RULE_KB.get(rule), dict) else {}
    mitigation = str(evidence.get("remediationKo") or (kb or {}).get("remediation") or "")
    template = str((kb or {}).get("suggested_fix") or "")

    return {
        "findingId": detail.get("findingId"),
        "rule": rule,
        "available": bool(mitigation),
        "mitigation": mitigation,
        "suggestedFixTemplate": template,
        # 템플릿의 플레이스홀더는 STATIC 분석에서 채울 수 없다. 실제로 필요한
        # 액션을 알려면 런타임 사용 이력이 필요하다(ADR §4.2 L3).
        "templateHasPlaceholder": "예시" in template,
        "confidence": "TEMPLATE_ONLY",
        "caveats": [
            "이 템플릿의 액션 목록은 예시입니다. 실제로 필요한 액션은 "
            "런타임 사용 이력(CloudTrail)이 있어야 확정할 수 있습니다."
        ] if "예시" in template else [],
        "source": evidence.get("source") or "static-kb",
        "exhaustive": True,
    }


def get_remediation_plan(
    ctx: ToolContext,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """조치 계획 — "뭘 고쳐야 해?"의 답. `exhaustive: True`."""
    return agg.remediation_plan(ctx.analysis, filters=filters)


def get_ismsp_result(ctx: ToolContext, controlId: str | None = None) -> dict[str, Any]:
    """이번 분석의 통제별 판정 결과. `exhaustive: True`."""
    ismsp = ctx.analysis.get("ismsp")
    controls = []
    if isinstance(ismsp, dict) and isinstance(ismsp.get("controls"), list):
        controls = [c for c in ismsp["controls"] if isinstance(c, dict)]

    if controlId:
        key = norm_key(str(controlId))
        controls = [c for c in controls if norm_key(str(c.get("controlId") or "")) == key]

    return {
        "controls": controls,
        "total": len(controls),
        "byStatus": agg.aggregate(ctx.analysis, "ismsp_status")["counts"],
        "available": bool(controls),
        "exhaustive": True,
    }


def get_graph(ctx: ToolContext) -> dict[str, Any]:
    """권한 경로 그래프 종합. `exhaustive: True`.

    "그래프 해석해줘"는 개별 경로 조회가 아니라 전체 종합이므로,
    종합값을 결정론적으로 계산해 반환한다. 에이전트는 이 값을 **서술**만 한다.
    """
    graph = ctx.analysis.get("graph")
    if not isinstance(graph, dict):
        return _err("GRAPH_UNAVAILABLE", "이 분석에는 그래프가 없습니다",
                    nodes=[], edges=[], paths=[])

    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]
    paths = [p for p in (graph.get("paths") or []) if isinstance(p, dict)]

    out_degree: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    for edge in edges:
        src = str(edge.get("src") or edge.get("from") or "")
        if src:
            out_degree[src] = out_degree.get(src, 0) + 1
        kind = str(edge.get("kind") or edge.get("capability") or "")
        if kind:
            kind_counts[kind] = kind_counts.get(kind, 0) + 1

    chokepoints = [
        str(f.get("principal") or "")
        for f in _findings(ctx.analysis)
        if f.get("chokepoint") and f.get("principal")
    ]

    return {
        "nodeCount": len(nodes),
        "edgeCount": len(edges),
        "pathCount": len(paths),
        "capabilityCounts": dict(sorted(kind_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "nodeKinds": dict(sorted(
            {str(n.get("kind") or ""): sum(1 for m in nodes if m.get("kind") == n.get("kind"))
             for n in nodes}.items()
        )),
        "entryPoints": sorted(
            ({"id": k, "outDegree": v} for k, v in out_degree.items()),
            key=lambda d: (-d["outDegree"], d["id"]),
        )[:5],
        "chokePoints": sorted(set(chokepoints)),
        "nodes": nodes,
        "edges": edges,
        "paths": paths,
        "exhaustive": True,
    }


# ─────────────────────────────────────────────────────────────
# E2 — 정적 지식베이스
# ─────────────────────────────────────────────────────────────


def search_ismsp(
    ctx: ToolContext,
    query: str | None = None,
    controlId: str | None = None,
) -> dict[str, Any]:
    """ISMS-P 통제 정의 — 체크리스트·법규·요구증적.

    `controlId` 지정 시 `exhaustive: True`(직접 조회), `query` 검색 시 False.

    `kbCoverage`를 함께 반환해 **"14개를 다룬다"는 사실을 숨기지 않는다.**
    나머지 87개를 물으면 "자동 점검 대상이 아니다"라고 정확히 말할 수 있다.
    """
    docs = [d for d in ctx.static_docs if d.source == "ismsp-kb"]
    controls = [d for d in docs if d.doc_id != "ismsp-kb:framework"]

    coverage_counts: dict[str, int] = {}
    for doc in controls:
        level = str(doc.meta.get("coverageLevel") or "")
        if level:
            coverage_counts[level] = coverage_counts.get(level, 0) + 1

    kb_coverage = {
        "defined": len(controls),
        "total101": len([d for d in ctx.static_docs if d.source == "controls-101"]),
        "byCoverageLevel": dict(sorted(coverage_counts.items())),
        # FULL 만이 자동 판정 대상이다. REFERENCE_ONLY 는 참고 신호일 뿐이며
        # "검사했다"고 말하면 과장이 된다(analyzer/ismsp/rag.py D-5·D-6).
        "autoJudgedOnly": coverage_counts.get("FULL", 0),
    }

    if controlId:
        key = norm_key(str(controlId))
        hit = [d for d in controls if norm_key(d.ref_id) == key]
        if not hit:
            named = [
                d for d in ctx.static_docs
                if d.source == "controls-101" and norm_key(d.ref_id) == key
            ]
            return {
                "items": [{"controlId": d.ref_id, "controlNameKo": d.meta.get("controlNameKo"),
                           "mapped": False} for d in named],
                "mapped": False,
                "reasonKo": (
                    f"{controlId}는 별표7 통제항목이지만 이 도구의 자동 점검 "
                    f"대상이 아닙니다. 이름만 확인할 수 있습니다."
                ) if named else f"{controlId}는 알려진 통제항목이 아닙니다.",
                "kbCoverage": kb_coverage,
                "exhaustive": True,
            }
        return {
            "items": [{"controlId": d.ref_id, **d.meta} for d in hit],
            "mapped": True,
            "kbCoverage": kb_coverage,
            "exhaustive": True,
        }

    if not query:
        return {
            "items": [{"controlId": d.ref_id, **d.meta} for d in controls],
            "kbCoverage": kb_coverage,
            "exhaustive": True,
        }

    hits = [
        h for h in ctx.retriever.search(str(query), limit=10)
        if h.source in ("ismsp-kb", "controls-101")
    ]
    return {
        "items": [{"controlId": h.ref_id, "title": h.title, **h.meta} for h in hits],
        "searchedWith": {"query": query},
        "kbCoverage": kb_coverage,
        "exhaustive": False,
    }


def get_analyzed_scope(ctx: ToolContext) -> dict[str, Any]:
    """무엇을 봤고 **무엇을 안 봤나**. `exhaustive: True`.

    "이 부분은 우리가 안 봤어요"를 근거 있게 말하기 위한 도구다.
    점수를 매기지 않는 대신 판단 재료를 제공하는 경로이기도 하다(ADR §4.1).
    """
    manifest = ctx.analysis.get("ingestion_manifest")
    manifest = manifest if isinstance(manifest, dict) else {}
    files = sorted({
        str(f.get("source_file") or f.get("file") or "")
        for f in _findings(ctx.analysis)
        if f.get("source_file") or f.get("file")
    })
    controls = [d for d in ctx.static_docs if d.source == "ismsp-kb" and d.doc_id != "ismsp-kb:framework"]

    return {
        "repo": ctx.analysis.get("repo"),
        "mode": ctx.analysis.get("mode") or ("RUNTIME_ENHANCED" if ctx.analysis.get("unusedPermissions") else "STATIC"),
        "filesWithFindings": files,
        "ingestionManifest": manifest,
        "ruleUniverse": list(agg.rule_universe()),
        "notAnalyzed": {
            "files": ["*.tfstate (정책상 미열람)", "*.tfvars 값 (메모리에만 사용)"],
            "areas": [
                "런타임 사용 이력 (STATIC 모드)",
                "네트워크 구성",
                "애플리케이션 코드",
                "운영 프로세스·조직 통제",
            ],
        },
        "ismspCoverage": {
            # 프레임워크 이름을 값으로 담는다. 키 이름(`ismspCoverage`)만으로는
            # "ISMS-P" 라는 표기가 근거 안에 존재하지 않아, 그 이름을 쓴 문장이
            # G1(인용 무결성)에 막힌다.
            "framework": "ISMS-P",
            "automated": len(controls),
            "total": len([d for d in ctx.static_docs if d.source == "controls-101"]),
        },
        "exhaustive": True,
    }


def search_docs(
    ctx: ToolContext,
    query: str,
    kind: str | None = None,
    limit: int = 8,
) -> dict[str, Any]:
    """제품 문서·소스 검색(E2). `exhaustive: False`.

    "그래프 어떻게 읽어?", "CONFIRMED 기준이 뭔데?", "왜 101개 다 안 봐?" 같은
    **제품 자체에 대한 질문**이 여기서 답해진다.

    손으로 쓴 용어집 대신 이미 있는 자산(CLAUDE.md·ADR·docstring·KB·graph.tsx)을
    근거로 연다. 낡지 않고, 예상 못 한 질문도 덮이며, 인용이 검증 가능하다.
    """
    return _src.search_docs(str(query or ""), kind=kind,
                            limit=max(1, min(int(limit or 8), 20)),
                            index=ctx.source_index)


def read_source(
    ctx: ToolContext,
    path: str,
    start: int | None = None,
    end: int | None = None,
) -> dict[str, Any]:
    """소스 인용(E2). 해당 파일 범위 내에서 `exhaustive: True`.

    반환된 `citation`(`path#L..@commit`)이 그대로 `evidenceIds`에 들어가고,
    검증 게이트 G2가 인용 라인의 실재를 대조한다.

    `source_access.yaml`의 deny가 allow보다 우선하며, 반환 직전 마스킹된다.
    """
    return _src.read_source(str(path or ""), start, end, index=ctx.source_index)


def get_unused_permissions(ctx: ToolContext) -> dict[str, Any]:
    """E3 관측 데이터 — 받아놓고 **실제로는 안 쓴** 권한. `exhaustive: True`.

    ⚠ 이 도구는 사다리(L4)와 진행 라벨에서 이름으로 불리고 있었는데
    **등록되어 있지 않았다.** 그래서 근거 원천 네 갈래 중 E3 이 통째로
    죽어 있었고, "안 쓰는 권한 있어?" 는 검색으로 흘러가 엉뚱하게 답해졌다.
    호출한 쪽은 `UNKNOWN_TOOL` 을 받고 조용히 넘어가므로 아무도 몰랐다.

    STATIC 분석에는 사용 이력이 없다. 그때는 **비어 있다고 말하지 않고
    "관측 자체를 하지 않았다"고 말한다** — 둘은 다른 사실이다.
    """
    items = ctx.analysis.get("unusedPermissions")
    items = [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []

    runtime = bool(items) or str(ctx.analysis.get("mode") or "") == "RUNTIME_ENHANCED"
    if not runtime:
        return {
            "observed": False,
            "items": [],
            "total": 0,
            # "0건"이 아니라 "안 봤다". 검사하지 않은 것을 안전하다고
            # 보고하지 않기 위한 구분이다.
            "reasonKo": "이 분석은 STATIC 모드라 런타임 사용 이력이 없습니다. "
                        "CloudTrail 로그를 올리면 미사용 권한을 찾을 수 있습니다.",
            "exhaustive": True,
        }

    def _grade(item: dict[str, Any]) -> str:
        return str(item.get("grade") or item.get("state") or "UNUSED")

    grades: dict[str, int] = {}
    for item in items:
        key = _grade(item)
        grades[key] = grades.get(key, 0) + 1

    principals = sorted({
        str(i.get("principal") or "") for i in items if i.get("principal")
    })

    return {
        "observed": True,
        "items": [
            {
                "principal": i.get("principal"),
                "service": i.get("service"),
                "action": i.get("action"),
                "resource": i.get("resource"),
                "grade": _grade(i),
                "removalPriority": i.get("removalPriority"),
                "lastUsed": i.get("lastUsed"),
                "usageCount": i.get("usageCount"),
                "source": i.get("source"),
            }
            for i in items
        ],
        "total": len(items),
        "byGrade": dict(sorted(grades.items())),
        "principals": principals,
        "exhaustive": True,
    }


def get_source_scope(ctx: ToolContext) -> dict[str, Any]:
    """E2 코퍼스 현황 — 무엇을 근거로 삼을 수 있는지. `exhaustive: True`."""
    return _src.corpus_stats(ctx.source_index)


def explain_term(ctx: ToolContext, term: str) -> dict[str, Any]:
    """용어 설명. `glossary.yaml` 캐시 우선, 미스 시 E2 폴백.

    캐시는 **지식의 경계가 아니라 성능 최적화**다. 사전에 없는 용어도
    제품 소스에서 찾아 답한다(ADR §3.5).
    """
    return _explain.explain_term(
        str(term or ""),
        search_docs=lambda q, limit=5: search_docs(ctx, q, limit=limit),
    )


def explain_view(ctx: ToolContext, viewId: str, element: str | None = None) -> dict[str, Any]:
    """화면 읽는 법. `views.yaml` 캐시 우선, 미스 시 E2 폴백.

    시각 문법은 `graph.tsx` 스타일 코드에만 존재한다. 캐시와 소스가 어긋나면
    **화면과 다른 설명**을 하게 되며 이는 사실상 할루시네이션이다.
    반환의 `verifyWith` 로 원본을 대조할 수 있다.
    """
    return _explain.explain_view(
        str(viewId or ""),
        element,
        search_docs=lambda q, limit=5: search_docs(ctx, q, limit=limit),
    )


def get_fix_guidance(ctx: ToolContext, findingId: str) -> dict[str, Any]:
    """"코드 어떻게 고쳐?"의 답. `exhaustive: True`.

    모드에 따라 답할 수 있는 구체성이 다르다 — STATIC 은 방향·템플릿까지,
    RUNTIME 은 관측된 실제 액션까지. STATIC 에서 액션을 특정하지 못하는 것은
    정책이 아니라 **근거 부재**이므로 지어내지 않는다(ADR §4.2).
    """
    key = norm_key(str(findingId or ""))
    for finding in _findings(ctx.analysis):
        if norm_key(str(finding.get("id") or finding.get("findingId") or "")) == key:
            return _explain.get_fix_guidance(ctx.analysis, finding)
    return _err("FINDING_NOT_FOUND", f"{findingId} 에 해당하는 항목이 없습니다")


def simulate_narrowing(
    ctx: ToolContext,
    currentActions: list[str],
    proposedActions: list[str],
) -> dict[str, Any]:
    """액션을 좁혔을 때 고위험 커버리지 변화. **판정 재계산이 아니다.**"""
    return _explain.simulate_narrowing(currentActions or [], proposedActions or [])


def list_capabilities(ctx: ToolContext) -> dict[str, Any]:
    """범위 밖 판정의 근거. `exhaustive: True`.

    `cannotAnswer`는 **거절 목록이 아니라 한계 고지 + 대안 트리거**다.
    여기 걸려도 대화가 끝나지 않고 `insteadTools`로 부분 답변을 만든다(ADR §5.4).
    """
    return {
        "canAnswer": [
            "IAM 권한 위험 판정과 근거",
            "권한 상승·접근 경로",
            "ISMS-P 자동 점검 항목의 판정 결과",
            "통제 정의·체크리스트·관련 법규·요구 증적",
            "조치 방향과 우선순위",
            "분석 범위(무엇을 봤고 안 봤는지)",
        ],
        "cannotAnswer": [
            {
                "topic": "코드 자동 수정·PR 생성",
                "reasonKo": "제품 정책(D-13)상 코드를 직접 수정하지 않습니다",
                "insteadKo": "수정 방향과 위치, 등록된 조치 템플릿은 알려드릴 수 있어요",
                "insteadTools": ["get_fix_guidance", "get_remediation_plan"],
            },
            {
                "topic": "안전 점수·등급·심사 통과 예측",
                "reasonKo": "안전 수준을 점수로 환산할 기준이 정의돼 있지 않습니다",
                "insteadKo": "판단에 쓸 수 있는 확인된 사실은 제공할 수 있어요",
                "insteadTools": ["get_analysis_overview", "aggregate", "get_analyzed_scope"],
            },
            {
                "topic": "다른 분석과의 비교",
                "reasonKo": "현재 세션은 분석 1건만 다룹니다",
                "insteadKo": "이번 분석의 현황은 전부 제공 가능합니다",
                "insteadTools": ["get_analysis_overview"],
            },
            {
                "topic": "조직 내부 보안정책 해석",
                "reasonKo": "조직 규정은 이 도구가 알 수 없습니다",
                "insteadKo": "판단 근거로 쓸 요구 증적 목록은 제공할 수 있어요",
                "insteadTools": ["search_ismsp"],
            },
            {
                "topic": "실시간 AWS 계정 상태 조회",
                "reasonKo": "IaC 코드를 분석하며 계정에 접속하지 않습니다",
                "insteadKo": "코드에 선언된 권한 구조는 전부 볼 수 있어요",
                "insteadTools": ["get_graph", "search_findings"],
            },
            {
                "topic": "ISMS-P 나머지 통제의 자동 판정",
                "reasonKo": "101개 중 자동 매핑된 항목만 판정합니다",
                "insteadKo": "매핑되지 않은 항목도 이름·요구사항은 확인할 수 있어요",
                "insteadTools": ["search_ismsp", "get_analyzed_scope"],
            },
        ],
        "exhaustive": True,
    }


# ─────────────────────────────────────────────────────────────
# 컨텍스트 · 레지스트리
# ─────────────────────────────────────────────────────────────


class ToolContext:
    """도구가 접근할 수 있는 것의 전부. 여기 없는 것은 근거가 될 수 없다."""

    def __init__(
        self,
        analysis: dict[str, Any],
        retriever: Retriever,
        source_index: Any | None = None,
    ) -> None:
        self.analysis = analysis if isinstance(analysis, dict) else {}
        self.retriever = retriever
        self.static_docs = build_static_docs()
        # E2 색인은 저장소 전체를 훑어 수 초가 걸린다. 프로세스당 1회이긴 하나
        # E2를 쓰지 않는 요청까지 비용을 물지 않도록 **첫 사용 시점에** 만든다.
        self._source_index = source_index

    @property
    def source_index(self) -> Any:
        if self._source_index is None:
            self._source_index = _src.get_index()
        return self._source_index


#: 도구 이름 → (함수, 인자 스키마). 스키마는 에이전트에 그대로 노출된다.
TOOLS: dict[str, tuple[Callable[..., dict[str, Any]], dict[str, Any]]] = {
    "get_analysis_overview": (get_analysis_overview, {"type": "object", "properties": {}}),
    "search_findings": (search_findings, {
        "type": "object",
        "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["query"],
    }),
    "get_finding": (get_finding, {
        "type": "object",
        "properties": {"findingId": {"type": "string"}},
        "required": ["findingId"],
    }),
    "aggregate": (aggregate, {
        "type": "object",
        "properties": {
            "dimension": {"type": "string", "enum": list(agg.DIMENSIONS)},
            "filters": {"type": "object"},
        },
        "required": ["dimension"],
    }),
    "top_findings": (top_findings, {
        "type": "object",
        "properties": {"limit": {"type": "integer"}, "filters": {"type": "object"}},
    }),
    "get_remediation": (get_remediation, {
        "type": "object",
        "properties": {"findingId": {"type": "string"}},
        "required": ["findingId"],
    }),
    "get_remediation_plan": (get_remediation_plan, {
        "type": "object",
        "properties": {"filters": {"type": "object"}},
    }),
    "search_ismsp": (search_ismsp, {
        "type": "object",
        "properties": {"query": {"type": "string"}, "controlId": {"type": "string"}},
    }),
    "get_ismsp_result": (get_ismsp_result, {
        "type": "object",
        "properties": {"controlId": {"type": "string"}},
    }),
    "get_graph": (get_graph, {"type": "object", "properties": {}}),
    "get_analyzed_scope": (get_analyzed_scope, {"type": "object", "properties": {}}),
    "search_docs": (search_docs, {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "kind": {"type": "string", "enum": ["doc", "code", "contract", "kb", "any"]},
            "limit": {"type": "integer"},
        },
        "required": ["query"],
    }),
    "read_source": (read_source, {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start": {"type": "integer"},
            "end": {"type": "integer"},
        },
        "required": ["path"],
    }),
    "get_unused_permissions": (
        get_unused_permissions, {"type": "object", "properties": {}}),
    "get_source_scope": (get_source_scope, {"type": "object", "properties": {}}),
    "explain_term": (explain_term, {
        "type": "object",
        "properties": {"term": {"type": "string"}},
        "required": ["term"],
    }),
    "explain_view": (explain_view, {
        "type": "object",
        "properties": {
            "viewId": {"type": "string",
                       "enum": ["graph", "ismsp_report", "evidence_card", "unused"]},
            "element": {"type": "string"},
        },
        "required": ["viewId"],
    }),
    "get_fix_guidance": (get_fix_guidance, {
        "type": "object",
        "properties": {"findingId": {"type": "string"}},
        "required": ["findingId"],
    }),
    "simulate_narrowing": (simulate_narrowing, {
        "type": "object",
        "properties": {
            "currentActions": {"type": "array", "items": {"type": "string"}},
            "proposedActions": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["currentActions", "proposedActions"],
    }),
    "list_capabilities": (list_capabilities, {"type": "object", "properties": {}}),
}


def call(ctx: ToolContext, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    """도구 호출 단일 진입점. **예외를 던지지 않는다.**

    알 수 없는 도구·잘못된 인자도 구조화된 오류로 반환해, 에이전트가
    다른 각도로 재시도할 수 있게 한다(응답 사다리가 끊기지 않도록).
    """
    entry = TOOLS.get(name)
    if entry is None:
        return _err("UNKNOWN_TOOL", f"{name} 은(는) 없는 도구입니다",
                    available=sorted(TOOLS))

    func, schema = entry
    args = dict(args or {})
    allowed = set((schema.get("properties") or {}).keys())
    unknown = sorted(set(args) - allowed)
    for key in unknown:
        args.pop(key)

    missing = [k for k in (schema.get("required") or []) if not args.get(k)]
    if missing:
        return _err("MISSING_ARGUMENT", f"필수 인자 누락: {', '.join(missing)}",
                    schema=schema)

    try:
        result = func(ctx, **args)
    except Exception as exc:                       # noqa: BLE001
        return _err("TOOL_FAILED", f"{name} 실행 실패: {exc!r}")

    if unknown:
        result = {**result, "ignoredArgs": unknown}
    return result


def tool_specs() -> list[dict[str, Any]]:
    """에이전트에 노출할 도구 명세."""
    return [
        {
            "name": name,
            "description": (func.__doc__ or "").strip().splitlines()[0],
            "parameters": schema,
        }
        for name, (func, schema) in sorted(TOOLS.items())
    ]
