"""응답 사다리 + 에이전트 루프(ADR D-28 v5 §5.1, §8).

사다리 — 위에서 아래로 내려가며 **반드시 어딘가에 걸린다**:

  L1  E1 직접      ID 로 바로 조회
  L2  E1 근접      하이브리드 검색
  L3  E2 제품 지식  문서·소스
  L4  E3 관측      런타임 사용 이력
  L5  E4 일반 지식  LLM (출처 문구 + 이 레포로 연결 의무)
  L6  메타 응답    "이건 이래서 어려운데, 대신 아는 건 이겁니다"
  L7  차단        안전 위반 3종 + 명백한 무관

**L6 는 실패할 수 없다.** `get_analysis_overview()` 가 어떤 상황에서도 결과를
반환하기 때문이다. 따라서 차단이 아닌 한 사다리는 항상 응답을 만든다.

LLM 없이도 동작한다:
  provider 를 주입하지 않으면 결정론 경로만 탄다. 이 경로의 문장은 도구
  반환값에서 **직접 구성**되므로 설계상 HR = 0 이다. LLM 장애·폐쇄망에서도
  사용자는 빈손이 되지 않는다.

불변식: 판정을 읽기만 한다. 네트워크·random·현재시각 미사용(LLM 호출 제외).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from . import chat_gate as gate
from . import chat_level as level_mod
from . import chat_plan as plan_mod
from . import chat_session as session_mod
from .chat_normalize import char_bigrams, extract_ids
from .chat_tools import TOOLS, ToolContext, call, tool_specs
from .chat_verify import Claim, Ledger, verify

MAX_TOOL_CALLS = 10

#: 진행 표시용 사람 친화 라벨.
_TOOL_LABELS: dict[str, str] = {
    "get_analysis_overview": "분석 요약 확인 중",
    "search_findings": "위반 항목 찾는 중",
    "get_finding": "항목 상세 확인 중",
    "aggregate": "전체 집계 중",
    "search_ismsp": "ISMS-P 통제 확인 중",
    "get_ismsp_result": "ISMS-P 판정 확인 중",
    "search_docs": "제품 문서 찾는 중",
    "read_source": "소스 인용 확인 중",
    "get_remediation": "조치 방법 확인 중",
    "get_remediation_plan": "조치 계획 만드는 중",
    "get_fix_guidance": "수정 방향 확인 중",
    "get_graph": "권한 경로 확인 중",
    "get_unused_permissions": "미사용 권한 확인 중",
    "explain_term": "용어 확인 중",
    "explain_view": "화면 설명 확인 중",
}


def _emit(
    hook: Callable[[str, dict[str, Any]], None] | None,
    event: str,
    payload: dict[str, Any],
) -> None:
    """이벤트 훅 호출. **훅이 죽어도 응답 생성을 막지 않는다.**"""
    if hook is None:
        return
    try:
        hook(event, payload)
    except Exception:                                      # noqa: BLE001
        pass

#: §5.2 금지 문구 — 단독으로 내보낼 수 없다. G9 가 강제한다.
FORBIDDEN_ALONE = (
    "관련 근거를 찾지 못했습니다",
    "현재 제공된 분석 근거만으로는 확인할 수 없습니다",
    "범위 밖입니다",
    "답변할 수 없습니다",
)


@dataclass
class Turn:
    """한 번의 응답. 감사 로그의 단위이기도 하다."""

    question: str
    ladder: list[str] = field(default_factory=list)
    blocks: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    trust: dict[str, Any] = field(default_factory=dict)
    blocked: dict[str, Any] | None = None
    resolution: dict[str, Any] | None = None
    level: str = level_mod.DEFAULT_LEVEL
    glossary: list[dict[str, str]] = field(default_factory=list)
    awaiting_choice: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "question": gate.mask_for_log(self.question),
            "ladder": self.ladder,
            "blocks": self.blocks,
            "claims": self.claims,
            "suggestions": self.suggestions,
            "toolCalls": self.tool_calls,
            "trust": self.trust,
            "blocked": self.blocked,
            # 재작성 결과는 **사용자에게 노출한다** — 오해를 즉시 교정할 수 있도록.
            "resolution": self.resolution,
            "level": self.level,
            "glossary": self.glossary,
            "awaitingChoice": self.awaiting_choice,
        }


# ─────────────────────────────────────────────────────────────
# 근거 수집
# ─────────────────────────────────────────────────────────────


class Collector:
    """도구 호출을 원장에 기록하며 실행한다. 중복 호출은 캐시한다."""

    def __init__(
        self,
        ctx: ToolContext,
        *,
        limit: int = MAX_TOOL_CALLS,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.ctx = ctx
        self.ledger = Ledger()
        self.calls: list[dict[str, Any]] = []
        self._limit = limit
        self._seen: dict[str, str] = {}
        self._on_event = on_event

    @property
    def exhausted(self) -> bool:
        return len(self.calls) >= self._limit

    def run(self, tool: str, args: dict[str, Any] | None = None) -> tuple[str, Any]:
        key = f"{tool}:{json.dumps(args or {}, sort_keys=True, ensure_ascii=False)}"
        if key in self._seen:
            evidence_id = self._seen[key]
            entry = self.ledger.get(evidence_id)
            return evidence_id, (entry.result if entry else None)
        if self.exhausted:
            return "", None

        # 진행 상황을 먼저 알린다 — 대기 중에도 무엇을 하는지 보이면
        # 지연 체감이 크게 낮아진다(ADR §12 tool_start).
        _emit(self._on_event, "tool_start", {
            "seq": len(self.calls) + 1, "tool": tool, "label": _TOOL_LABELS.get(tool, tool),
        })
        result = call(self.ctx, tool, args or {})
        evidence_id = self.ledger.add_tool_call(tool, args or {}, result)
        self._seen[key] = evidence_id
        self.calls.append({
            "seq": len(self.calls) + 1,
            "tool": tool,
            "args": args or {},
            "error": (result or {}).get("error") if isinstance(result, dict) else None,
            "exhaustive": bool(isinstance(result, dict) and result.get("exhaustive")),
        })
        return evidence_id, result


def _ok(result: Any) -> bool:
    return isinstance(result, dict) and not result.get("error")


# ─────────────────────────────────────────────────────────────
# 사다리 각 단
# ─────────────────────────────────────────────────────────────


#: 순위·최상급 의도. "가장 위험한 게 뭐야?" 는 **검색이 아니라 정렬** 질문이다.
#:
#: 이 단이 없으면 질문의 낱말("위반", "위험")이 KB 문서와 매칭돼 통제 항목이
#: 1위로 올라오고, 정작 사용자가 물은 "가장 위험한 것"이 답에 나오지 않는다.
#: 실제로 "가장 위험한 위반이 뭐야?" 가 ISMS-P 2.2.6(보안 위반 시 조치)로
#: 답해졌다. 낱말은 겹쳤지만 질문에 답하지는 못한 것이다.
_RANK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(가장|제일|최고|최우선|우선순위|top\s*\d*)", re.IGNORECASE),
    re.compile(r"(시급|급한|심각한|위험한|중요한).{0,6}(게|것|항목|위반|건|거)"),
    re.compile(r"(먼저|우선).{0,6}(고쳐|조치|해결|봐야|처리)"),
    re.compile(r"(순서|순위|랭킹|정렬)"),
)


def is_ranking_question(question: str) -> bool:
    """순위·최상급을 묻는가. 애매하면 False — 잘못 켜도 손해는 없지만
    검색 결과를 밀어내므로 좁게 판정한다."""
    text = question or ""
    return any(pattern.search(text) for pattern in _RANK_PATTERNS)


def _l0_rank(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """순위 질문은 정렬된 상위 항목을 **가장 먼저** 근거로 삼는다.

    정렬 키는 조치 계획과 동일한 고정 키(`PLAN_SORT_KEYS`)라서 같은 질문에
    항상 같은 순서가 나온다 — 순위가 대화마다 흔들리면 신뢰를 잃는다.
    """
    if not is_ranking_question(question):
        return []
    # "가장 심각한 문제 해결법" 처럼 **한 절 안에서** 순위와 조치를 함께
    # 물으면 조치가 답이다. 순위는 조치 계획이 이미 담고 있으므로, 여기서
    # 1위만 소개하면 질문의 뒷부분("해결법")이 통째로 버려진다.
    #
    # 그러나 "가장 위험한 게 뭐고 어떻게 고쳐?" 는 순위를 **따로** 물었다.
    # 이때도 근거를 버리면 물어본 것 중 하나가 답에서 사라진다 — 실제로
    # 그랬다.
    if _FIX_INTENT.search(question or "") and not asks_rank_separately(question):
        return []
    evidence_id, result = collector.run("top_findings", {"limit": 5})
    if _ok(result) and result.get("items"):
        return [(evidence_id, result)]
    return []


#: finding ID 의 모양. `RULE-<hex>` 또는 `T-<번호>`.
_FINDING_ID_SHAPE = re.compile(r"^[A-Z][A-Z0-9-]+-[0-9a-f]{6,}$|^T-\d+$")


def _l0_finding(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """"왜 위험해?" · "~라는 건가?" — **그 항목의 근거를 통째로** 가져온다.

    검색으로는 안 된다. 검색 결과에는 판정 근거(`decisionTrace`)도 설명
    (`evidence.explainKo`)도 없어서, 낱말이 겹친 아무 항목이나 소개하는
    문장이 나갔다 — "그 위협에 대해 설명해" 에 ISMS-P 3.5.3 이 답으로 왔다.
    """
    text = question or ""
    if not (_WHY_INTENT.search(text) or _CONFIRM_INTENT.search(text)):
        return []

    finding_id = extract_ids(text).get("findingId")
    if finding_id:
        evidence_id, result = collector.run("get_finding", {"findingId": finding_id})
        if _ok(result):
            return [(evidence_id, result)]

    # ID 가 없으면 후보를 순서대로 조회한다.
    #
    # **1위를 그대로 믿으면 안 된다.** 검색 상위에는 규칙 ID(`TRUST-PUBLIC`)나
    # ISMS-P 통제(`3.5.3`)가 섞여 오는데, 둘 다 finding 이 아니라서 조회에
    # 실패한다. 실패하면 근거가 비고, 다시 검색 문장이 앞에 서게 된다.
    # **모양이 맞는 것만 조회한다.** 검색 상위에는 규칙 ID(`TRUST-PUBLIC`)나
    # ISMS-P 통제(`3.5.3`)가 섞여 오는데, 둘 다 finding 이 아니라서 조회에
    # 실패한다. 실패해도 도구 예산은 그대로 깎이고, 예산이 바닥나면 마지막
    # 단(L6)이 개요를 못 받아 근거 없는 문장이 나간다.
    candidates: list[str] = []
    hits = collector.run("search_findings", {"query": text, "limit": 5})[1]
    items = (hits or {}).get("items") if isinstance(hits, dict) else None
    for item in items if isinstance(items, list) else []:
        value = item.get("id") if isinstance(item, dict) else None
        if isinstance(value, str) and _FINDING_ID_SHAPE.match(value):
            candidates.append(value)

    if not candidates:
        ranked = collector.run("top_findings", {"limit": 1})[1]
        top = (ranked or {}).get("items") if isinstance(ranked, dict) else None
        for item in top if isinstance(top, list) else []:
            value = item.get("findingId") if isinstance(item, dict) else None
            if isinstance(value, str) and value:
                candidates.append(value)

    for target in candidates[:2]:
        evidence_id, result = collector.run("get_finding", {"findingId": target})
        if _ok(result):
            return [(evidence_id, result)]
    return []


def _l0_locate(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """"그게 어디 파일에 있어?" — **위치를 말하려면 위치를 가진 근거가 있어야 한다.**

    검색만으로는 안 된다. 검색이 돌려주는 항목에는 파일·줄이 없어서,
    위치를 물었는데 낱말이 겹친 아무 항목이나 소개하는 문장이 나갔다.
    """
    if not _LOCATE_INTENT.search(question or ""):
        return []
    finding_id = extract_ids(question or "").get("findingId")
    if finding_id:
        evidence_id, result = collector.run("get_finding", {"findingId": finding_id})
        if _ok(result):
            return [(evidence_id, result)]
    evidence_id, result = collector.run("top_findings", {"limit": 5})
    if _ok(result) and result.get("items"):
        return [(evidence_id, result)]
    return []


#: 화면 이름 → `views.yaml` 의 view_id. 사용자는 "저 그래프", "권한 그래프",
#: "경로 그림" 처럼 부르지 화면 ID 로 부르지 않는다.
_VIEW_ALIASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(그래프|graph|경로\s*그림|권한\s*경로|노드|엣지|화살표)"), "graph"),
    (re.compile(r"(isms-?p|보고서|리포트|report|통제\s*항목)", re.IGNORECASE), "ismsp_report"),
    (re.compile(r"(근거\s*카드|증적|evidence|증명\s*체인|판정\s*근거)"), "evidence_card"),
    (re.compile(r"(미사용|안\s*쓰는|unused|사용\s*이력)"), "unused"),
)

#: "이거 어떻게 읽어?" 류. 값이 아니라 **읽는 법**을 묻는 질문이다.
#: 좁게 잡는다 — "미사용 권한 알려줘" 는 화면 보는 법이 아니라 값을 묻는다.
_HOWTO_READ = re.compile(
    r"(해석|읽는|읽어|읽으|보는\s*법|어떻게\s*(보|봐|읽|해석)|"
    r"무슨\s*뜻|의미(가|는|를)?|설명(해|좀|부탁)|뭘\s*보)"
)

#: 용어 질문의 신호. 용어집 표제어가 **실제로 등장할 때만** 함께 본다.
_TERM_ASK = re.compile(r"(뭐야|뭔가요|무슨\s*뜻|의미|설명|알려줘|뜻이)")


def _l3_view(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """화면 읽는 법 — "저 그래프 어떻게 해석해?"

    이 단이 없으면 질문의 낱말이 ISMS-P 통제 제목과 매칭돼 엉뚱한 통제가
    답으로 나간다. 실제로 "그래프 해석하는 방법" 이
    **ISMS-P 3.3.1 개인정보 제3자 제공** 으로 답해졌다. `explain_view` 라는
    정확한 도구가 있는데도 사다리에 연결돼 있지 않아 한 번도 불리지 않았다.
    """
    text = question or ""
    if not _HOWTO_READ.search(text):
        return []

    for pattern, view_id in _VIEW_ALIASES:
        if not pattern.search(text):
            continue
        evidence_id, result = collector.run("explain_view", {"viewId": view_id})
        if _ok(result):
            return [(evidence_id, result)]
    return []


def _l3_term(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """용어 설명 — "CONFIRMED 가 무슨 뜻이야?"

    용어집에 있는 말이 질문에 그대로 등장하면 그것을 묻는 것으로 본다.
    """
    text = question or ""
    if not _TERM_ASK.search(text):
        return []

    for term in _glossary_terms():
        if term.lower() in text.lower():
            evidence_id, result = collector.run("explain_term", {"term": term})
            if _ok(result):
                return [(evidence_id, result)]
    return []


def _glossary_terms() -> tuple[str, ...]:
    """용어집 표제어. 긴 것부터 본다 — 짧은 말이 긴 말을 가로채지 않도록."""
    try:
        from .chat_explain import load_glossary

        terms = list(load_glossary())
    except Exception:                                      # noqa: BLE001
        return ()
    return tuple(sorted(terms, key=len, reverse=True))


#: 집계 의도 → 집계 차원. "isms-p 로 뭘 검증했어?" 는 검색이 아니라
#: **전수 집계** 질문이다. 낱말이 겹치는 문서를 하나 집어오는 것으로는
#: 답이 되지 않는다.
_AGGREGATE_INTENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(isms-?p|아이에스엠에스)", re.IGNORECASE), "ismsp_status"),
    (re.compile(r"(심각도|등급|위험도|severity|critical|high)별?"), "severity"),
    (re.compile(r"(규칙|유형|종류|rule|타입)별?"), "rule"),
    (re.compile(r"(판정|tier|confirmed|potential)별?", re.IGNORECASE), "tier"),
    (re.compile(r"(파일|경로|어디)별"), "file"),
    (re.compile(r"(주체|역할|계정|principal|role)별"), "principal"),
)

#: 집계를 원한다는 신호. "정리해줘", "현황", "몇 개", "요약".
_AGGREGATE_VERBS = re.compile(
    r"(정리|요약|현황|분포|통계|집계|나눠|분류|검증|점검|확인했|몇\s*(개|건|가지)|"
    r"어떤\s*(거|것|걸)|무엇을|뭘)"
)

#: "뭘 봤고 뭘 안 봤어?" — 분석 **범위** 질문.
#: 좁게 잡는다. `뭘` 하나만으로 판정했더니 "뭘 할 수 있어?"(능력 질문)까지
#: 걸려들어 엉뚱한 답이 앞에 섰다.
_SCOPE_QUESTION = re.compile(
    r"((뭘|무엇을|어디까지|어디부터).{0,8}(봤|본\s|분석|검사|점검|다뤄)|"
    r"(분석|검사|점검)\s*범위|커버리지|"
    r"(안|못)\s*(본|봤|다룬)|제외|빠진)"
)


def _l0_aggregate(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """전수 집계 — "isms-p 로 어떤 거 검증해서 정리한 거야?"

    이 단이 없으면 질문의 낱말("isms-p")이 KB 문서와 매칭돼
    "ISMS-P 인증기준 개요 항목이에요" 같은 **질문에 답하지 않는 문장**이
    나간다. 실제로 그랬다. 집계 도구는 있었지만 사다리에 없었다.
    """
    text = question or ""
    out: list[tuple[str, Any]] = []

    # 범위 질문이면 **집계 동사가 없어도** 범위 도구를 부른다.
    #
    # 예전에는 `_AGGREGATE_VERBS` 를 함께 요구했는데, "분석 범위가 어떻게
    # 돼?" 에는 그 낱말이 없어 도구가 돌지 않았다. 그런데도 골든셋은
    # 통과했다 — 검색이 집어온 문장에 우연히 "ISMS-P" 가 들어 있었기
    # 때문이다. **엉뚱한 이유로 초록이던 시험**이었다.
    if _SCOPE_QUESTION.search(text):
        evidence_id, result = collector.run("get_analyzed_scope", {})
        if _ok(result):
            out.append((evidence_id, result))

    if not _AGGREGATE_VERBS.search(text):
        return out

    for pattern, dimension in _AGGREGATE_INTENTS:
        if not pattern.search(text):
            continue
        evidence_id, result = collector.run("aggregate", {"dimension": dimension})
        if _ok(result):
            out.append((evidence_id, result))
        break
    return out


#: 조치·수정 의도. "어떻게 고쳐?", "뭐부터 손봐야 해?"
#:
#: `줄이` 는 어미까지 본다. "몇 번째 **줄이**야?" 는 위치 질문인데 '권한을
#: 줄이다' 로 읽혀 조치 질문이 됐다 — 낱말 하나가 두 뜻인 자리다.
_FIX_INTENT = re.compile(
    r"(고쳐|고치|수정|조치|해결|바꿔|바꾸|완화|줄이(?=[면고는자세어여기려])|줄여|"
    r"축소|막|대응|remediat|fix)"
)

#: 계획을 원한다는 신호 — 개별 항목이 아니라 순서·목록.
_PLAN_INTENT = re.compile(
    r"(계획|순서|우선|먼저|부터|목록|리스트|전부|모두|다\s|플랜|roadmap)")

#: 그래프·경로 질문. "누가 어디까지 갈 수 있어?", "차단 지점 어디야?"
_GRAPH_INTENT = re.compile(
    r"(권한\s*경로|경로|그래프|graph|노드|엣지|차단\s*지점|chokepoint|"
    r"블라스트|blast|도달|누가\s*어디|어디까지)"
)

#: 가정 질문. "이 권한 빼면 어떻게 돼?"
_WHATIF_INTENT = re.compile(
    r"(빼면|제거하면|줄이면|축소하면|바꾸면|없애면|only|만\s*남기|로\s*바꾸)"
)

#: 원문 확인. "그 파일 보여줘", "코드 원문 보여줘"
_SOURCE_INTENT = re.compile(r"(원문|소스|코드)\s*(를)?\s*(보여|확인|읽|줘|알려)|파일\s*내용")

#: 능력 질문. "뭘 할 수 있어?"
_CAPABILITY_INTENT = re.compile(
    r"(뭘\s*할\s*수|무엇을\s*할\s*수|어떤\s*걸?\s*(물어|답|할)|기능|도움말|사용법|"
    r"할\s*수\s*있는\s*(것|거)|못\s*하는|안\s*되는)"
)

#: 지식 범위 질문. "무슨 문서를 보고 있어?"
_SOURCE_SCOPE_INTENT = re.compile(
    r"(무슨|어떤|몇\s*개).{0,10}(문서|소스|파일).{0,10}(보|알|가지|있)|"
    r"(지식|자료)\s*(범위|출처)"
)


#: 개수·요약 질문. 개요 문장이 그대로 답이 된다.
_COUNT_INTENT = re.compile(
    r"(몇\s*(개|건|가지|명)|개수|총\s*몇|얼마나|요약|정리해|결론|한\s*줄로|간단히)"
)

#: 나열 요청. "그 8개 나열", "전부 보여줘", "목록 줘"
#: 개수만 말하는 것과 하나씩 보여주는 것은 다른 요구다.
_LIST_INTENT = re.compile(
    r"(나열|목록|리스트|list|열거|하나씩|각각|뭐뭐|뭔지)|"
    r"(전부|모두|다|싹)\s*(보여|알려|말해|줘|나열|출력)"
)

#: 한 번에 보여줄 최대 항목 수. 넘으면 남은 개수를 밝힌다.
_LIST_LIMIT = 10


def _l0_list(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """나열 — "그 8개 나열해줘"

    "몇 건이야?" 와 다른 질문이다. 개수는 이미 알고 있고 **무엇인지**를 묻는
    것이므로, 집계로 답하면 같은 말을 반복하는 셈이 된다.
    """
    if not _LIST_INTENT.search(question or ""):
        return []
    evidence_id, result = collector.run("top_findings", {"limit": _LIST_LIMIT})
    if _ok(result) and result.get("items"):
        return [(evidence_id, result)]
    return []


def _l0_fix(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """조치 — "어떻게 고쳐?" · "뭐부터 손봐야 해?"

    두 갈래다. **계획**을 물으면 전수 정렬된 조치 계획을, **특정 항목**을
    물으면 그 항목의 수정 방향과 등록된 템플릿을 준다.

    LLM 이 IAM 정책을 지어내면 사용자가 그것을 붙여넣어 인프라가 망가진다.
    그래서 조치는 항상 **등록된 것만** 말한다(G7 이 이를 강제한다).
    """
    text = question or ""
    if not _FIX_INTENT.search(text):
        return []

    out: list[tuple[str, Any]] = []
    slots = extract_ids(text)
    finding_ids = list(slots.get("findingId", ()))

    if finding_ids:
        for finding_id in finding_ids[:1]:
            evidence_id, result = collector.run("get_fix_guidance", {"findingId": finding_id})
            if _ok(result):
                out.append((evidence_id, result))
            evidence_id, result = collector.run("get_remediation", {"findingId": finding_id})
            if _ok(result) and result.get("available"):
                out.append((evidence_id, result))
        if out:
            return out

    # 대상이 지정되지 않았으면 계획에서 1순위를 찾는다. 전수 정렬이라
    # "뭐부터"에도 답할 수 있다.
    plan_id, plan = collector.run("get_remediation_plan", {})
    if not (_ok(plan) and plan.get("steps")):
        return out

    wants_plan = bool(_PLAN_INTENT.search(text))
    guidance_pair = None
    if not wants_plan:
        top = plan["steps"][0]
        guidance_id, guidance = collector.run(
            "get_fix_guidance", {"findingId": top.get("findingId")})
        if _ok(guidance):
            guidance_pair = (guidance_id, guidance)

    # **순서가 곧 답이다.** 앞에 놓인 것이 첫 문장이 된다.
    # "어떻게 고쳐?" 에는 고치는 방법이, "뭐부터 고쳐?" 에는 순서가 먼저 와야 한다.
    # 계획을 앞에 두었더니 "고칠 게 7개인데 첫 번째는 …" 만 나가고 정작
    # **고치는 방법은 한 줄도 나가지 않았다.**
    if guidance_pair is not None:
        out.append(guidance_pair)
    out.append((plan_id, plan))
    return out


def _l0_graph(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """권한 경로 — "누가 어디까지 갈 수 있어?" · "차단 지점 어디야?"

    화면 읽는 법(`explain_view`)과 다르다. 저쪽은 **보는 법**, 이쪽은 **값**이다.
    """
    text = question or ""
    if not _GRAPH_INTENT.search(text):
        return []
    # "그래프 어떻게 읽어?" 는 설명 질문이다. 그건 explain_view 가 맡는다.
    if _HOWTO_READ.search(text) and not re.search(
        r"(몇|개수|어디|누가|보여|알려|목록)", text
    ):
        return []
    evidence_id, result = collector.run("get_graph", {})
    return [(evidence_id, result)] if _ok(result) else []


def _l0_whatif(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """가정 — "이 권한 빼면 어떻게 돼?"

    **판정을 다시 계산하지 않는다.** 액션 커버리지 기준의 심볼릭 비교일
    뿐이며, 도구가 그 한계를 `noteKo` 로 함께 반환한다.
    """
    text = question or ""
    if not (_WHATIF_INTENT.search(text) and _FIX_INTENT.search(text)):
        return []

    # 비교 대상은 현재 분석에서 관측된 액션이어야 한다. 지어내지 않는다.
    _, plan = collector.run("get_remediation_plan", {})
    if not (_ok(plan) and plan.get("steps")):
        return []
    _, guidance = collector.run(
        "get_fix_guidance", {"findingId": plan["steps"][0].get("findingId")})
    current = list((guidance or {}).get("currentActions") or [])
    proposed = list((guidance or {}).get("narrowedCandidate")
                    or (guidance or {}).get("observedActions") or [])
    if not current or not proposed:
        return []

    evidence_id, result = collector.run(
        "simulate_narrowing", {"currentActions": current, "proposedActions": proposed})
    return [(evidence_id, result)] if _ok(result) else []


def _l0_source(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """원문 확인 — "그 파일 보여줘"

    검색으로 후보를 찾은 뒤 **그 경로를 그대로** 읽는다. 경로를 지어내면
    존재하지 않는 파일을 인용하게 된다.
    """
    text = question or ""
    if not _SOURCE_INTENT.search(text):
        return []

    _, hits = collector.run("search_docs", {"query": text, "limit": 3})
    items = (hits or {}).get("items") or []
    if not items:
        return []
    path = str(items[0].get("path") or "")
    if not path:
        return []
    evidence_id, result = collector.run("read_source", {"path": path})
    return [(evidence_id, result)] if _ok(result) else []


def _l0_capability(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """능력·지식 범위 — "뭘 할 수 있어?" · "무슨 문서를 보고 있어?"

    **못 하는 것도 말한다.** 할 수 있는 것만 나열하면 사용자가 없는 기능을
    기대하게 되고, 그 기대는 결국 실망으로 돌아온다.
    """
    text = question or ""
    out: list[tuple[str, Any]] = []

    if _CAPABILITY_INTENT.search(text):
        evidence_id, result = collector.run("list_capabilities", {})
        if _ok(result):
            out.append((evidence_id, result))

    if _SOURCE_SCOPE_INTENT.search(text):
        evidence_id, result = collector.run("get_source_scope", {})
        if _ok(result):
            out.append((evidence_id, result))
    return out


def _l1_direct(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """ID 가 잡히면 유사도 검색을 거치지 않고 직접 조회한다."""
    out: list[tuple[str, Any]] = []
    slots = extract_ids(question)

    for control_id in slots.get("controlId", ()):
        evidence_id, result = collector.run("search_ismsp", {"controlId": control_id})
        if _ok(result):
            out.append((evidence_id, result))
        evidence_id, result = collector.run("get_ismsp_result", {"controlId": control_id})
        if _ok(result) and result.get("available"):
            out.append((evidence_id, result))

    for finding_id in slots.get("findingId", ()):
        evidence_id, result = collector.run("get_finding", {"findingId": finding_id})
        if _ok(result):
            out.append((evidence_id, result))

    for rule_id in slots.get("ruleId", ()):
        evidence_id, result = collector.run("search_findings", {"query": rule_id, "limit": 5})
        if _ok(result) and result.get("items"):
            out.append((evidence_id, result))
    return out


def _l2_search(question: str, collector: Collector) -> list[tuple[str, Any]]:
    evidence_id, result = collector.run("search_findings", {"query": question, "limit": 10})
    return [(evidence_id, result)] if _ok(result) and result.get("items") else []


def _l3_product(question: str, collector: Collector) -> list[tuple[str, Any]]:
    evidence_id, result = collector.run("search_docs", {"query": question, "limit": 5})
    return [(evidence_id, result)] if _ok(result) and result.get("items") else []


#: 미사용 권한 질문. "안 쓰는 권한 있어?"
_UNUSED_INTENT = re.compile(
    r"(미사용|안\s*쓰는|안\s*쓴|사용\s*안|불필요한|과도한)\s*권한|"
    r"unused|사용\s*이력|cloudtrail", re.IGNORECASE
)


def _l0_unused(question: str, collector: Collector) -> list[tuple[str, Any]]:
    """E3 관측 — "안 쓰는 권한 있어?"

    관측하지 않았을 때도 **결과를 낸다.** "0건"이 아니라 "런타임 이력이 없어
    보지 못했다"고 말해야 하기 때문이다. 둘을 같게 취급하면 검사하지 않은
    것을 안전하다고 보고하게 된다.
    """
    if not _UNUSED_INTENT.search(question or ""):
        return []
    evidence_id, result = collector.run("get_unused_permissions", {})
    return [(evidence_id, result)] if _ok(result) else []


def _l4_runtime(collector: Collector) -> list[tuple[str, Any]]:
    evidence_id, result = collector.run("get_unused_permissions", {})
    if _ok(result) and result.get("items"):
        return [(evidence_id, result)]
    return []


def _l6_meta(collector: Collector) -> tuple[str, Any]:
    """항상 성립하는 마지막 단. 여기가 사다리의 바닥이다."""
    return collector.run("get_analysis_overview", {})


# ─────────────────────────────────────────────────────────────
# 결정론 응답 조립 (LLM 없이)
# ─────────────────────────────────────────────────────────────


def _severity_line(overview: dict[str, Any]) -> str:
    by_sev = overview.get("bySeverity") or {}
    parts = [f"{k} {v}건" for k, v in by_sev.items() if v]
    return " · ".join(parts)


def _referenced_rules(gathered: list[tuple[str, Any]]) -> set[str]:
    """수집된 근거가 가리키는 규칙 ID.

    "S3 문제 있어?" → 검색이 `rule-kb:S3-PUBLIC` 을 집으면 그 규칙이 질문의
    대상이다. 질문 문자열을 파싱하지 않고 **근거에서 역으로 알아낸다.**
    """
    rules: set[str] = set()
    for _, result in gathered:
        if not isinstance(result, dict):
            continue
        # 상위 결과만 본다. mappedRules(그 통제가 참조하는 규칙들)는 제외한다 —
        # 통제 하나가 규칙 4개를 참조하므로 대상이 뭉뚱그려진다.
        for item in (result.get("items") or [])[:3]:
            if not isinstance(item, dict):
                continue
            meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
            for value in (item.get("id"), meta.get("rule")):
                if isinstance(value, str) and value.isupper() and "-" in value:
                    rules.add(value)
        if isinstance(result.get("rule"), str):
            rules.add(result["rule"])
    return rules


#: 답의 종류. 질문이 요구하는 것과 문장이 제공하는 것을 같은 어휘로 맞춘다.
INTENTS: tuple[str, ...] = (
    "fix", "plan", "list", "rank", "locate", "why", "confirm",
    "explain_view", "explain_term", "define",
    "aggregate", "scope", "capability", "graph", "whatif", "unused",
    "source_scope", "source", "detail", "search", "doc",
)

#: "증적이 뭐야", "최소권한이 뭐야" — **용어의 뜻**을 묻는다.
#:
#: `explain_term` 과 다르다. 저쪽은 우리 용어 사전(14개)에 있는 말이고,
#: 이쪽은 **없는 말**이다. 그런데 사전에 없다고 질문이 아닌 것은 아니다 —
#: '증적' 은 ISMS-P 의 핵심 용어인데 우리 사전에는 내부 필드명만 들어 있다.
#:
#: 사전에 없으면 의도 자체가 잡히지 않아 검색으로 샜고, 정작 맞는 답
#: (일반 지식 + 출처 문구)은 맨 뒤에 붙어 나갔다. 근거 화이트리스트의
#: E4(일반 지식) 기둥이 이미 그 답을 만들고 있었는데 앞에 세우지 못한 것이다.
_DEFINE_INTENT = re.compile(
    r"([가-힣A-Za-z][가-힣A-Za-z0-9_\- ]{0,20}?)\s*"
    r"(?:이란|란|가|이|은|는)?\s*"
    r"(뭐야|뭐죠|뭔가요|무엇인가요|무슨\s*뜻|뜻이\s*뭐|정의가\s*뭐)"
)


#: 뜻을 물은 것이 아니라 **대상을 물은** 말. "가장 위험한 게", "이거" 처럼
#: 가리키는 말이 잡히면 정의 질문이 아니다.
_BARE_SUBJECT = re.compile(
    r"^(게|것|거|이거|그거|저거|이것|그것|저것|무엇|누구|어디|언제)$"
    r"|(한|인|일|될)\s*(게|것|거)$"
    r"|^(문제|항목|이슈|위협|원인|이유)$"
)


def _asked_term(question: str) -> str:
    """뜻을 물은 말. 없으면 빈 문자열."""
    match = _DEFINE_INTENT.search(question or "")
    if not match:
        return ""
    return (match.group(1) or "").strip()


#: "왜 위험해?", "그 위협 설명해" — **항목 자체의 설명**을 요구한다.
#:
#: 이 의도가 없어서 "그 위협에 대해 설명해" 가 아무 의도에도 걸리지 않았고,
#: 검색이 낱말만 보고 ISMS-P 3.5.3(정보주체에 대한 통지)을 집어왔다.
#: 정작 근거에는 `evidence.explainKo` 라는 **딱 그 답**이 들어 있었다.
_WHY_INTENT = re.compile(
    r"왜\s*(위험|문제|심각|안\s*되|나쁜|취약)|"
    r"설명\s*(해|좀|부탁|해줘|해주세요)|"
    r"(에\s*대해|에\s*대한)\s*(설명|알려)|"
    r"무슨\s*(문제|위협|일)|어떤\s*(위험|문제)|위험한\s*(이유|까닭)"
)

#: "~라는 건가?", "~맞아?" — **확인**을 요구한다. 예/아니오가 필요한 자리다.
#:
#: 여기에 개수 요약("문제 8건이 나왔어요")으로 답하면 질문에 답한 것이 아니다.
_CONFIRM_INTENT = re.compile(
    r"(라는\s*(건|거|것)|다는\s*(건|거|것)|인\s*(건|거|것)가|"
    r"맞(아|나|습니까|나요|죠|지)|그런\s*(건|거)|"
    r"열려\s*있(다는|는\s*거)|인가요|인가\?|건가)"
)

#: "그게 어디 파일에 있어?" — **위치**를 묻는다.
#: 좁게 잡는다. "차단 지점 어디야?"(그래프)까지 걸리면 안 되므로 파일·줄·
#: 위치·경로 같은 소스 위치 낱말을 함께 요구한다.
_LOCATE_INTENT = re.compile(
    r"(어디|어느|무슨)\s*(파일|경로)|"
    r"(파일|경로|위치)\s*(이|가|은|는|를)?\s*(어디|어느|뭐)|"
    r"몇\s*번째?\s*줄|"
    r"(소스|코드)\s*(상\s*)?(위치|어디)|"
    r"어디\s*(에|있)"
)


def _mentioned_term(text: str) -> str:
    """질문에 등장하는 용어집 표제어. 긴 것부터 본다."""
    lowered = (text or "").lower()
    for term in _glossary_terms():
        if term.lower() in lowered:
            return term
    return ""


#: 절을 나누는 자리 — 한 질문이 **여러 개를 물을 때**.
#:
#: 왜 필요한가:
#:   "가장 위험한 게 뭐고 그게 어디 파일에 있고 어떻게 수정하면 돼?"
#:   는 세 가지를 묻는다. 질문을 한 덩어리로만 보면 '수정' 하나가 '가장
#:   위험한' 을 눌러버려(아래 `rank` 억제 규칙) 물어본 것 중 둘이 통째로
#:   사라진다. 실제로 그렇게 답이 나갔다.
#:
#: 좁게 자른다. 아래는 연결어미가 **아니다**:
#:   `-고 있다`(진행) · `-고 싶다`(희망) · `-라고/-다고`(인용) · `-고 나서`
_CLAUSE_SPLIT = re.compile(
    r"(?<![라다자으래])고\s+(?!있|싶|계|나서|나면|말|해서)(?=[가-힣A-Za-z])"
    r"|(?<=[가-힣])며\s+"
    r"|\s*그리고\s+"
    r"|\s*,\s*"
    r"|\s+및\s+"
)


def _clauses(question: str) -> list[str]:
    """질문을 절 단위로 나눈다. 나눌 자리가 없으면 통째로 하나."""
    parts = [p.strip() for p in _CLAUSE_SPLIT.split(question or "")]
    return [p for p in parts if p]


def question_parts(question: str) -> tuple[tuple[str, ...], ...]:
    """절마다 어떤 답을 요구하는지. **복합 질문 판별의 근거.**"""
    return tuple(_detect_one(clause) for clause in _clauses(question))


def asks_rank_separately(question: str) -> bool:
    """순위를 **따로 한 절로** 물었는가.

    "제일 위험한 거 어떻게 고쳐?" 는 한 절이고 답은 조치다 — 순위는
    조치 계획이 이미 담는다. 그러나 "제일 위험한 게 뭐고 어떻게 고쳐?" 는
    순위를 따로 물었으므로 1위가 무엇인지 **말해야 한다.**
    """
    clauses = _clauses(question)
    if len(clauses) < 2:
        return False
    return any(
        is_ranking_question(clause) and not _FIX_INTENT.search(clause)
        for clause in clauses
    )


def detect_intents(question: str) -> tuple[str, ...]:
    """질문이 요구하는 답의 종류를 **우선순위 순으로** 뽑는다.

    사다리 실행 순서와 분리하는 것이 핵심이다. 예전에는 첫 문장이 어느
    단계가 먼저 돌았느냐로 정해졌고, 그래서 근거를 다 모아놓고도 질문에
    답하지 못하는 일이 반복됐다 — "어떻게 고쳐?" 에 계획 머리말이,
    "몇 건이야?" 에 파이썬 docstring 이 첫 문장으로 나갔다.

    **여러 개를 물으면 여러 개를 돌려준다.** 질문 전체만 보면 의도끼리
    서로를 눌러(예: `fix` 가 `rank` 를 억제) 물어본 것이 조용히 사라진다.
    절별로 한 번 더 보고, 절들이 서로 다른 것을 물었을 때만 **물어본
    순서**를 따른다. 절이 하나면 예전과 완전히 같게 동작한다.
    """
    text = question or ""
    whole = _detect_one(text)

    parts = [p for p in question_parts(text) if p]
    if len(parts) >= 2:
        asked: list[str] = []
        for part in parts:            # 물어본 순서가 곧 답할 순서
            for intent in part:
                if intent not in asked:
                    asked.append(intent)
        if len({intent for part in parts for intent in part}) >= 2:
            for intent in whole:      # 절로 쪼개면 안 보이는 것도 버리지 않는다
                if intent not in asked:
                    asked.append(intent)
            return tuple(asked)
    return whole


def _detect_one(question: str) -> tuple[str, ...]:
    """절 하나(또는 질문 전체)가 요구하는 답의 종류."""
    text = question or ""
    found: list[str] = []

    def add(name: str) -> None:
        if name not in found:
            found.append(name)

    wants_plan = bool(_PLAN_INTENT.search(text))

    # **대상이 분명하면 그쪽이 이긴다.** "조치" 같은 낱말은 두 뜻으로 쓰인다 —
    # "조치 계획"(수정)과 "ISMS-P 조치 필요 항목"(집계). 대상(ISMS-P·심각도·
    # 규칙…)과 개수 질문이 함께 오면 집계를 묻는 것이다.
    dimension_anchor = any(
        pattern.search(text) for pattern, _ in _AGGREGATE_INTENTS
    )
    if dimension_anchor and _COUNT_INTENT.search(text):
        add("aggregate")

    if _LIST_INTENT.search(text):
        add("list")
    if _FIX_INTENT.search(text):
        # "어떻게 고쳐?" 는 방법이, "뭐부터 고쳐?" 는 순서가 먼저다.
        add("plan") if wants_plan else add("fix")
        add("fix") if wants_plan else add("plan")
    if _WHATIF_INTENT.search(text):
        add("whatif")
    # 화면 설명은 **읽는 법을 물을 때만**. 대상만 언급하는 것으로는 부족하다.
    if _HOWTO_READ.search(text) and any(p.search(text) for p, _ in _VIEW_ALIASES):
        add("explain_view")

    # 용어 설명은 **용어집 표제어가 실제로 등장할 때만**. 그러지 않으면
    # "뭐야"·"알려줘" 가 들어간 거의 모든 질문이 용어 질문이 된다.
    if _TERM_ASK.search(text) and _mentioned_term(text):
        add("explain_term")


    if _UNUSED_INTENT.search(text):
        add("unused")
    if _GRAPH_INTENT.search(text):
        add("graph")
    # 집계는 **대상이 있거나 개수를 물을 때만**. `_AGGREGATE_VERBS` 하나로는
    # "뭘 할 수 있어?" 까지 집계 질문이 된다.
    if (dimension_anchor and _AGGREGATE_VERBS.search(text)) or _COUNT_INTENT.search(text):
        add("aggregate")
    if _SCOPE_QUESTION.search(text):
        add("scope")
    if _CAPABILITY_INTENT.search(text):
        add("capability")
    if _SOURCE_SCOPE_INTENT.search(text):
        add("source_scope")
    if _SOURCE_INTENT.search(text):
        add("source")
    if is_ranking_question(text) and "fix" not in found and "plan" not in found:
        add("rank")
    # 위치는 **순위 뒤에** 본다. "제일 위험한 거 어디 파일에 있어?" 는 한
    # 절이고, 1위 소개 문장이 위치를 이미 달고 나가기 때문이다. 앞에 두면
    # 그 질문의 첫 문장이 위치만 말하는 문장으로 바뀐다.
    if _LOCATE_INTENT.search(text):
        add("locate")
    # 설명·확인은 **검색보다 앞**이다. 검색은 낱말이 겹치면 무엇이든
    # 집어오므로, 질문이 무엇을 요구하는지 먼저 정해야 한다.
    if _WHY_INTENT.search(text):
        add("why")
    if _CONFIRM_INTENT.search(text):
        add("confirm")
    if extract_ids(text).get("findingId"):
        add("detail")

    # 우리 사전에 없는 말이어도 **뜻을 물은 것은 맞다.** 다만 가장 마지막에
    # 본다 — "가장 위험한 게 뭐야?" 는 순위 질문이지 정의 질문이 아니고,
    # 그런 문장도 "…게 뭐야" 라는 같은 꼬리를 갖기 때문이다.
    term = _asked_term(text)
    if (
        term
        and not found                      # 더 구체적인 의도가 이미 잡혔으면 그쪽
        and not _BARE_SUBJECT.search(term)
        and not extract_ids(text)
    ):
        add("define")
    return tuple(found)


def _result_intent(result: dict[str, Any], *, wants_list: bool) -> str:
    """도구 반환값이 **어떤 종류의 답인지**.

    반환값의 모양으로 판별한다. 도구 이름이 아니라 모양을 보는 이유는,
    같은 도구가 질문에 따라 다른 종류의 답이 되기 때문이다 —
    `top_findings` 는 순위이기도 하고 목록이기도 하다.
    """
    if result.get("directionKo"):
        return "fix"
    if result.get("totalSteps") is not None:
        return "plan"
    if result.get("sortKeys"):
        return "list" if wants_list else "rank"
    if result.get("viewId"):
        return "explain_view"
    if result.get("definitionKo") or result.get("easyKo"):
        return "explain_term"
    if result.get("dimension"):
        return "aggregate"
    if result.get("ruleUniverse") is not None:
        return "scope"
    if result.get("canAnswer"):
        return "capability"
    if result.get("nodeCount") is not None:
        return "graph"
    if isinstance(result.get("current"), dict) and isinstance(result.get("proposed"), dict):
        return "whatif"
    if result.get("observed") is not None:
        return "unused"
    if result.get("byKind"):
        return "source_scope"
    if result.get("path") and result.get("content"):
        return "source"
    if result.get("findingId") and result.get("titleKo"):
        return "detail"
    items = result.get("items")
    if isinstance(items, list) and items and isinstance(items[0], dict):
        return "doc" if items[0].get("path") and not items[0].get("controlId") else "search"
    return ""


def _finding_claim(
    evidence_id: str, result: dict[str, Any], kind: str
) -> Claim | None:
    """항목 하나를 **설명**하거나 **확인**하는 문장.

    두 질문 모두 답할 재료가 근거 안에 이미 있었다 —
    `evidence.explainKo`(왜 위험한가)와 `decisionTrace`(무엇을 확인했는가).
    쓰이지 않았을 뿐이다.
    """
    title = str(result.get("titleKo") or result.get("rule") or "").strip()
    if not title:
        return None

    tier = str(result.get("tier") or "")
    severity = str(result.get("severity") or "")
    evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
    explain = str((evidence or {}).get("explainKo") or "").strip()

    if kind == "why":
        if not explain:
            return None
        grade = f" (판정 {tier}" + (f", 심각도 {severity})" if severity else ")") if tier else ""
        return Claim(
            kind="FACT",
            canonical_text=f"{result.get('findingId')} {title}: {explain}{grade}",
            text=f"{_topic(title)} 이런 게 문제예요. {explain}{grade}",
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # confirm — **예/아니오를 지어내지 않는다.** 엔진이 실제로 확인한 것을
    # 그대로 보여준다. 사용자의 문장이 맞는지는 그것을 보고 판단할 수 있다.
    trace = result.get("decisionTrace")
    checks = [
        str(step.get("check") or "")
        for step in (trace if isinstance(trace, list) else [])
        if isinstance(step, dict) and step.get("passed") and step.get("check")
    ]
    principal = str(result.get("principal") or "").strip()
    who = f"{_topic(principal)} " if principal else ""
    verified = f" 확인된 것: {', '.join(checks[:3])}." if checks else ""

    return Claim(
        kind="FACT",
        canonical_text=(
            f"{result.get('findingId')} 는 {title} 로 판정되었습니다"
            + (f" (판정 {tier})." if tier else ".")
            + (f" 확인 항목: {', '.join(checks)}." if checks else "")
        ),
        text=f"확인해보니 {who}{title} 로 판정됐어요.{verified}",
        evidence_ids=(evidence_id,),
        origin="deterministic",
    )


def _build_claim(
    evidence_id: str,
    result: dict[str, Any],
    *,
    wants_list: bool,
    wants: tuple[str, ...] = (),
) -> tuple[str, Claim] | None:
    """근거 하나 → (답의 종류, 문장). 만들 수 없으면 None.

    `wants`(질문이 요구한 종류)를 받는 이유: **같은 근거가 질문에 따라 다른
    문장이 되어야 한다.** `get_finding` 한 건으로 "이게 뭐야"(detail),
    "왜 위험해"(why), "~라는 건가"(confirm) 를 모두 답할 수 있는데, 예전에는
    항상 detail 문장("… 항목이에요")만 나갔다.
    """
    intent = _result_intent(result, wants_list=wants_list)
    if not intent:
        return None

    if intent == "detail":
        for kind in ("why", "confirm"):
            if kind in wants:
                built = _finding_claim(evidence_id, result, kind)
                if built is not None:
                    return kind, built

    special = _special_claim(evidence_id, result)
    if special is not None:
        return intent, special

    summary = _aggregate_claim(evidence_id, result)
    if summary is not None:
        return intent, summary

    explanation = _explanation_claim(evidence_id, result)
    if explanation is not None:
        return intent, explanation

    if intent == "detail":
        return intent, Claim(
            kind="FACT",
            canonical_text=(
                f"{result['findingId']} {result['titleKo']} — "
                f"심각도 {result.get('severity')}, 판정 {result.get('tier')}."
            ),
            text=f"{result['titleKo']} 항목이에요.",
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    items = result.get("items") or []
    head = items[0] if items and isinstance(items[0], dict) else {}
    if not head:
        return None

    if intent == "list":
        listing = _listing_claim(evidence_id, result, True)
        return (intent, listing) if listing is not None else None

    if intent == "rank":
        return _ranked_claim(evidence_id, result, head)

    if intent == "doc":
        # 경로만 말하는 문장은 아무것도 답하지 않는다. 발췌를 함께 싣는다.
        snippet = _first_sentence(head.get("excerpt"))
        if not snippet:
            return None
        return intent, Claim(
            kind="FACT",
            canonical_text=f"{head['path']} 에 이렇게 적혀 있습니다. {snippet}",
            text=f"{snippet} ({head['path']})",
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    ref = str(head.get("controlId") or head.get("findingId") or head.get("id") or "")
    title = str(
        head.get("controlNameKo") or head.get("titleKo")
        or head.get("title") or head.get("path") or ""
    ).strip()
    if not title:
        return None
    coverage = str(head.get("coverageLevel") or "")
    suffix = f" 자동 점검 범위는 {coverage}입니다." if coverage else ""
    return intent, Claim(
        kind="FACT",
        canonical_text=f"{ref} {title}.".strip() + suffix,
        text=f"{title} 항목이에요." + (f" (자동 점검 {coverage})" if coverage else ""),
        evidence_ids=(evidence_id,),
        origin="deterministic",
    )


def _ranked_claim(
    evidence_id: str,
    result: dict[str, Any],
    head: dict[str, Any],
) -> tuple[str, Claim] | None:
    """순위 1위 소개. **빈 슬롯으로 문장을 만들지 않는다.**"""
    severity = str(head.get("severity") or "")
    title = str(head.get("titleKo") or head.get("rule")
                or head.get("findingId") or "").strip()
    if not title:
        return None

    location = str(head.get("location") or head.get("file") or "").strip()
    where = f" 위치는 {location} 입니다." if location else ""
    where_easy = f" ({location})" if location else ""

    return "rank", Claim(
        kind="FACT",
        canonical_text=(
            f"가장 시급한 항목은 {head.get('findingId')} {title} 입니다"
            + (f" (심각도 {severity}" if severity else "")
            + (f", 판정 {head.get('tier')})." if severity and head.get("tier")
               else ")." if severity else ".")
            + where
        ),
        text=(
            f"제일 먼저 볼 건 {title} 예요."
            + (f" (심각도 {severity})" if severity else "")
            + where_easy
        ),
        evidence_ids=(evidence_id,),
        origin="deterministic",
    )


#: 질문 의도와 무관하게 뒤로 미루는 종류. 다른 답이 하나도 없을 때만 쓴다.
_WEAK_INTENTS = ("doc",)

#: ISMS-P 통제를 소개하는 문장인가.
_CONTROL_CLAIM = re.compile(r"^\s*ISMS-P\s*\d\.\d")
#: 질문이 ISMS-P·통제 번호를 실제로 언급했는가.
_ASKS_CONTROL = re.compile(r"(isms|인증\s*기준|통제|\d\.\d)", re.IGNORECASE)


def _off_topic(intent: str, claim: Claim, question: str) -> bool:
    """묻지도 않은 대상을 소개하는 문장인가.

    검색은 낱말만 겹치면 무엇이든 집어온다. "그 위협에 대해 설명해" 에
    ISMS-P 3.5.3(정보주체에 대한 통지)이, "분석 범위가 어떻게 돼?" 에
    ISMS-P 2.11.3(이상행위 분석)이 1위로 올라온 것이 그 결과다.
    낱말이 겹쳤을 뿐 질문에 답하지 않는다.

    통제 항목은 **질문이 ISMS-P 를 언급했을 때만** 앞에 설 수 있다.
    """
    if intent not in ("search", "doc", "detail"):
        return False

    # 낱말 뜻을 물었는데 소스 코드 조각을 내미는 것도 같은 실패다.
    # "증적이 뭐야" 의 첫 문장이 `loader.py` 의 docstring 이었다 —
    # '증적' 이라는 낱말이 거기 있었을 뿐 뜻을 말해주지 않는다.
    if "define" in detect_intents(question or ""):
        return True

    if not _CONTROL_CLAIM.search(claim.display):
        return False
    return not _ASKS_CONTROL.search(question or "")

#: 복합 질문에 답할 수 있는 최대 조각 수.
#: 사람이 한 번에 묻는 것은 실측상 셋을 넘지 않았고("뭐가 / 어디에 / 어떻게"),
#: 넘어가면 답이 길어져 정작 물어본 것이 묻힌다.
_MAX_ANSWERED_PARTS = 3


def _specific_claims(
    gathered: list[tuple[str, Any]],
    *,
    question: str = "",
    allow_source_fallback: bool = True,
) -> list[Claim]:
    """질문에 직접 대응하는 문장 — 개요보다 **먼저** 나가야 한다.

    **어느 문장이 앞에 설지는 질문이 정한다.** 근거를 모은 순서가 아니라.
    이 구분이 없어서 같은 실패가 네 번 반복됐다: 도구는 정확히 불렸고
    근거도 다 모였는데, 앞에 선 문장이 질문에 답하지 않았다.
    """
    intents = detect_intents(question)
    wants_list = "list" in intents

    candidates: list[tuple[str, Claim]] = []
    for evidence_id, result in gathered:
        if not isinstance(result, dict):
            continue
        built = _build_claim(
            evidence_id, result, wants_list=wants_list, wants=intents
        )
        if built is not None:
            candidates.append(built)

    if not candidates:
        return []

    # 복합 질문이면 **절마다 대표 의도 하나**가 순위의 기준이다.
    #
    # 평평한 `intents` 만 보면 한 절이 만들어낸 짝(`fix`+`plan`)이 다른 절의
    # 몫을 빼앗는다. 실제로 "…어떻게 고쳐 …이거 맞아?" 에서 `plan` 문장이
    # `confirm` 자리를 차지해 물어본 것 하나가 사라졌다.
    wanted: list[str] = []
    for part in [p for p in question_parts(question) if p]:
        if part[0] not in wanted:
            wanted.append(part[0])
    compound = len(wanted) >= 2

    def rank(index: int, item: tuple[str, Claim]) -> tuple[int, int, int, int]:
        intent, _ = item
        # ① 절 단위로 물어본 순서 (복합 질문에서만)
        part_rank = (
            wanted.index(intent) if compound and intent in wanted
            else len(wanted)
        )
        # ② 질문이 요구한 종류인가 (요구 순서대로)
        want = intents.index(intent) if intent in intents else len(intents) + 1
        # ③ 약한 종류는 뒤로. 묻지도 않은 대상을 소개하는 문장도 함께.
        weak = 1 if (intent in _WEAK_INTENTS
                     or _off_topic(intent, item[1], question)) else 0
        # ④ 같으면 수집 순서 유지
        return (part_rank, want, weak, index)

    ordered = [c for _, c in sorted(
        ((rank(i, c), c) for i, c in enumerate(candidates)), key=lambda pair: pair[0]
    )]

    strong = [
        (i, c) for i, c in ordered
        if i not in _WEAK_INTENTS and not _off_topic(i, c, question)
    ]
    if not strong:
        # 남은 것이 전부 "묻지도 않은 대상" 이면 **아무 문장도 앞세우지
        # 않는다.** 개요가 대신 답한다 — 엉뚱한 통제를 소개하느니 지금
        # 분석이 어떤지 말하는 편이 정직하다.
        usable = [c for i, c in ordered if not _off_topic(i, c, question)]
        if not usable:
            return []
        return usable[:1] if allow_source_fallback else []

    # 질문이 특정 종류를 요구했으면 그 답 하나로 충분하다. 검색이 낱말로
    # 걸어온 항목을 덧붙이면 답이 흐려진다.
    limit = 1 if intents and strong[0][0] in intents else 2

    # **여러 개를 물었으면 여러 개를 답한다.** 물어본 것 중 답할 수 있는
    # 종류만큼 자리를 내준다. 한 절짜리 질문은 위 계산 그대로다 —
    # 답을 늘리는 것은 복합 질문에서만이어야 답이 흐려지지 않는다.
    if compound:
        # 절마다 **대표 의도 하나씩**만 센다. 한 절이 만들어내는 `fix`·`plan`
        # 같은 짝은 두 번 물은 것이 아니라 한 번 물은 것의 두 후보다 —
        # 둘 다 내보내면 묻지도 않은 문장이 답에 끼어든다.
        answerable = [i for i in wanted if any(kind == i for kind, _ in strong)]
        limit = max(limit, min(len(answerable), _MAX_ANSWERED_PARTS))

    picked = list(strong[:limit])

    # 물어봤는데 아무 문장도 덮지 못한 조각은 **말해준다.** 조용히 빠지면
    # 답이 완성된 것처럼 보이는데 물어본 것 하나가 사라진다 — 지금까지
    # 반복된 실패가 전부 이 모양이었다.
    if "locate" in intents:
        # 위치를 **먼저** 물었으면 위치 문장이 서야 한다. 1위 소개 문장이
        # 위치를 달고 있어도 마찬가지다 — 사용자는 첫 문장을 읽고 답이
        # 됐는지 판단하는데, 순위 말투로 시작하면 답이 아닌 것처럼 읽힌다.
        leads = intents[0] == "locate"
        located = _locate_claim(
            gathered, covered=[] if leads else [c for _, c in picked]
        )
        if located is not None and leads:
            # 1위 소개는 이 문장이 이미 담고 있다(항목 이름 + 위치).
            picked = [(kind, c) for kind, c in picked if kind != "rank"]
        if located is not None:
            # 물어본 자리에 끼워 넣는다. 뒤에 붙이면 "뭐가·어디에·어떻게"
            # 순으로 물은 사람이 답을 뒤죽박죽으로 읽게 된다.
            where = intents.index("locate")
            at = sum(
                1 for kind, _ in picked
                if kind in intents and intents.index(kind) < where
            )
            picked.insert(at, ("locate", located))

    return [c for _, c in picked]


#: `파일:줄` 또는 `파일` 꼴. 이미 위치를 말한 문장을 다시 말하지 않기 위한 검사.
_PATH_HINT = re.compile(r"[\w./\\-]+\.(tf|tfvars|json|ya?ml|py|ts|js)(:\d+)?")


def _locate_claim(
    gathered: list[tuple[str, Any]], *, covered: list[Claim]
) -> Claim | None:
    """"그게 어디 파일에 있어?" 에 대한 답.

    위치를 **알면 말하고, 모르면 모른다고 말한다.** 후자가 중요하다 —
    분석 리포트에 소스 위치가 비어 있을 수 있는데, 그때 아무 말도 하지
    않으면 사용자는 답을 받은 줄 알고 물어본 것이 사라진다.

    "위치가 비어 있다" 는 세상에 대한 부재 주장이 아니라 **우리 산출물을
    관측한 사실**이므로 FACT 로 둔다. G6(전수 근거)의 대상이 아니다.
    """
    if any(_PATH_HINT.search(c.display) for c in covered):
        return None

    for evidence_id, result in gathered:
        if not isinstance(result, dict):
            continue
        head: dict[str, Any] | None = None
        items = result.get("items")
        if isinstance(items, list) and items and isinstance(items[0], dict):
            head = items[0]
        elif result.get("findingId"):
            head = result

        if head is None or not head.get("findingId"):
            continue

        title = str(head.get("titleKo") or head.get("rule")
                    or head.get("findingId") or "").strip()
        location = str(head.get("location") or head.get("file") or "").strip()

        if location:
            return Claim(
                kind="FACT",
                canonical_text=f"{head['findingId']} 의 위치는 {location} 입니다.",
                text=f"{_topic(title)} {location} 에 있어요.",
                evidence_ids=(evidence_id,),
                origin="deterministic",
            )

        # 위치를 모를 때도 **대신 짚을 것**을 준다. "없어요" 로 끝내면
        # 사용자는 다음에 뭘 해야 할지 알 수 없다.
        principal = str(head.get("principal") or "").strip()
        instead = f" 대신 주체 이름은 {principal} 예요." if principal else ""
        return Claim(
            kind="FACT",
            canonical_text=(
                f"{head['findingId']} 의 소스 위치(파일·줄)는 이 분석 결과에 "
                f"기록되어 있지 않습니다."
            ),
            text=(
                f"{_topic(title)} 어느 파일 몇 줄인지가 이 분석 결과에 "
                f"안 담겨 있어요.{instead}"
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )
    return None


#: 두 문장이 같은 말인지 판정하는 하한. **포함률**을 쓴다 —
#: 짧은 쪽 문자쌍 중 몇 %가 긴 쪽에도 있는가.
#:
#: 자카드(합집합 기준)를 먼저 썼다가 바꿨다. LLM 은 같은 사실을 늘 더 길게
#: 말하기 때문에, 표현이 길어질수록 분모가 커져 같은 의미인데 점수가 떨어졌다.
#: 실측 — 같은 의미 쌍의 자카드는 0.21~0.38 로 흔들렸지만 포함률은
#: 0.41~0.66 으로 안정적이었다. 같은 종류·같은 대상·같은 수치를 이미
#: 통과한 쌍만 여기 오므로, 무관 쌍의 최대는 0.18 이었다.
_DUP_CONTAINMENT = 0.35

#: 이보다 짧은 문장은 포함률이 쉽게 1 이 된다("없습니다" 가 긴 문장에 통째로
#: 들어가는 식). 짧을 때는 합집합 기준으로 더 엄격하게 본다.
_MIN_BIGRAMS = 12
_SHORT_JACCARD = 0.35

#: 부정 표현. **문자 겹침으로는 부정을 볼 수 없다.**
#: "위반이 확인되었습니다" 와 "위반이 확인되지 않았습니다" 는 글자가 거의
#: 같은데 정반대 사실이다. 합쳐지면 사실이 뒤집힌다 — 겹침을 재기 전에 막는다.
_NEGATION = re.compile(r"(않(았|는|은|다|습)|없(다|습|음|는|이)|아니|못\s|미(확인|발견|검출))")

_DIGITS = re.compile(r"\d+(?:\.\d+)?")


def _dup_signature(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """중복 판정의 뼈대 — 이 문장이 **무엇에 대해** 무슨 **수치**를 말하는가.

    문자 겹침만으로 판정하면 "T-001 은 critical 이다" 와 "T-001 의 조치는
    버킷 정책 수정이다" 처럼 대상만 같고 내용이 다른 문장까지 합쳐진다.
    ID 와 숫자가 먼저 일치해야 후보가 된다.
    """
    slots = extract_ids(text or "")
    ids = frozenset(value for values in slots.values() for value in values)

    # ID 안의 숫자는 수치가 아니다. "2.5.5" 에서 "2.5"·"5" 가 떨어져 나와
    # 수치로 잡히면, 통제 번호가 다르다는 이유로 같은 문장이 갈라지거나
    # 반대로 엉뚱한 문장이 붙는다. 수치는 "7건"·"72점" 같은 것만 센다.
    numbers = frozenset(
        token for token in _DIGITS.findall(text or "")
        if not any(token in identifier for identifier in ids)
    )
    return ids, numbers


def _same_meaning(left: Claim, right: Claim) -> bool:
    """두 문장이 사실상 같은 말인가.

    LLM 은 결정론 경로가 이미 말한 것을 자기 문장으로 다시 말하는 경향이
    있다. 실제 응답에서 "제일 먼저 볼 건 S3 버킷 공개 노출이에요" 와
    "가장 위험한 위반 사항은 'S3 버킷 공개 노출'(findingId: T-001)로…" 가
    나란히 나갔다. 둘 다 참이지만 사용자에게는 같은 말을 두 번 하는 것이다.
    """
    if left.kind != right.kind:
        return False

    left_ids, left_numbers = _dup_signature(left.canonical_text)
    right_ids, right_numbers = _dup_signature(right.canonical_text)

    # **충돌하지 않으면** 후보로 본다. 한쪽이 ID 를 더 달고 있는 경우가 흔하다 —
    # "특수 계정 및 권한 관리 항목입니다" 와 "ISMS-P 2.5.5 특수 계정 및 권한
    # 관리 항목입니다" 는 같은 말인데 앞쪽에 붙은 이름 수만 다르다.
    # 반대로 서로의 부분집합이 아니면(T-001 vs T-002) 확실히 다른 이야기다.
    if not (left_ids <= right_ids or right_ids <= left_ids):
        return False
    if left_numbers and right_numbers and left_numbers != right_numbers:
        return False

    # 부정 여부가 다르면 같은 말이 아니다. 겹침 점수보다 먼저 본다.
    if bool(_NEGATION.search(left.canonical_text)) != bool(
        _NEGATION.search(right.canonical_text)
    ):
        return False

    left_grams = set(char_bigrams(left.canonical_text))
    right_grams = set(char_bigrams(right.canonical_text))
    if not left_grams or not right_grams:
        return False

    shared = len(left_grams & right_grams)
    shorter = min(len(left_grams), len(right_grams))

    if shorter < _MIN_BIGRAMS:
        return shared / len(left_grams | right_grams) >= _SHORT_JACCARD
    return shared / shorter >= _DUP_CONTAINMENT


def _prefer(left: Claim, right: Claim) -> Claim:
    """중복 중 무엇을 남길까.

    **결정론 문장을 우선한다.** 구조상 근거를 벗어날 수 없고, 읽기 수준
    변환도 이미 적용돼 답변 전체의 말투가 일정해진다. 같은 출처끼리면
    더 구체적인(긴) 쪽을 남긴다.
    """
    if left.origin != right.origin:
        return left if left.origin == "deterministic" else right
    return left if len(left.canonical_text) >= len(right.canonical_text) else right


def _dedupe(claims: list[Claim]) -> list[Claim]:
    """같은 말을 두 번 하지 않는다.

    도구가 다르면 근거 ID 도 다르므로 검증은 둘 다 통과한다. 게이트로는
    잡히지 않는 품질 결함이다. 남길 쪽을 고르되 **근거 ID 는 합쳐서**
    인용을 잃지 않는다.
    """
    kept: list[Claim] = []
    for claim in claims:
        canonical = _norm_claim(claim.canonical_text)
        if not canonical:
            kept.append(claim)
            continue

        merged_at = -1
        for index, existing in enumerate(kept):
            other = _norm_claim(existing.canonical_text)
            contained = bool(other) and (canonical in other or other in canonical)
            if contained or _same_meaning(existing, claim):
                merged_at = index
                break

        if merged_at < 0:
            kept.append(claim)
            continue

        existing = kept[merged_at]
        winner = _prefer(existing, claim)
        kept[merged_at] = replace(
            winner,
            evidence_ids=tuple(
                dict.fromkeys(existing.evidence_ids + claim.evidence_ids)
            ),
        )
    return kept


def _norm_claim(text: str) -> str:
    """비교용 정규화. 공백·문장부호 차이는 같은 문장으로 본다."""
    return re.sub(r"[\s.,·—\-()]+", "", str(text or ""))


def _first_sentence(excerpt: Any, *, limit: int = 160) -> str:
    """발췌의 첫 의미 있는 줄. 주석 기호와 YAML 키는 걷어낸다."""
    text = str(excerpt or "")
    for raw in text.splitlines():
        line = raw.strip().lstrip("#").strip()
        if len(line) < 8 or line.endswith(":"):
            continue
        # `definitionKo: 미사용·과다 권한의 …` → 값만 남긴다.
        if ":" in line and not line.startswith(("http", "arn:")):
            head, _, tail = line.partition(":")
            if tail.strip() and " " not in head.strip():
                line = tail.strip()
        if len(line) >= 8:
            return line[:limit]
    return ""


def _listing_claim(
    evidence_id: str,
    result: dict[str, Any],
    wanted: bool,
) -> Claim | None:
    """상위 목록을 **하나씩** 문장으로. 나열을 요청했을 때만."""
    if not wanted or not result.get("sortKeys"):
        return None
    items = [i for i in (result.get("items") or []) if isinstance(i, dict)]
    if not items:
        return None

    lines: list[str] = []
    for index, item in enumerate(items, start=1):
        title = str(item.get("titleKo") or item.get("rule")
                    or item.get("findingId") or "").strip()
        if not title:
            continue
        severity = str(item.get("severity") or "")
        location = str(item.get("location") or item.get("file") or "").strip()
        lines.append(
            f"{index}. {title}"
            + (f" [{severity}]" if severity else "")
            + (f" — {location}" if location else "")
        )
    if not lines:
        return None

    total = result.get("totalAvailable", len(items))
    rest = int(total) - len(lines)
    # 잘렸으면 **잘렸다고 말한다.** 조용히 자르면 전부 보여준 것처럼 읽힌다.
    tail = f" 나머지 {rest}건은 목록에서 생략했습니다." if rest > 0 else ""
    tail_easy = f" (나머지 {rest}건은 접었어요.)" if rest > 0 else ""

    body = " ".join(lines)
    return Claim(
        kind="FACT",
        canonical_text=f"확인된 항목은 다음과 같습니다. {body}{tail}",
        text=f"이렇게 나왔어요. {body}{tail_easy}",
        evidence_ids=(evidence_id,),
        origin="deterministic",
    )


def _special_claim(evidence_id: str, result: dict[str, Any]) -> Claim | None:
    """조치·그래프·가정·원문·능력 결과를 문장으로.

    이 도구들은 목록도 집계도 아니라 각자의 모양을 갖는다. 공통 렌더로
    묶으려다 보면 어느 한쪽이 반드시 어색해진다.
    """
    # ── 조치 방향 (get_fix_guidance) ──────────────────────
    direction = _one_line(result.get("directionKo"))
    if direction:
        confidence = str(result.get("confidence") or "")
        caveat = _one_line((result.get("caveats") or [None])[0])
        # 템플릿에 플레이스홀더가 있으면 **반드시 그 사실을 말한다.**
        # 예시 액션을 실제 정책으로 오해하고 붙여넣으면 인프라가 망가진다.
        warn = " 다만 템플릿의 액션 목록은 예시라 그대로 쓰면 안 됩니다." \
            if result.get("templateHasPlaceholder") else ""
        return Claim(
            kind="FACT",
            canonical_text=f"{result.get('rule', '')} 항목의 조치 방향은 다음과 같습니다. "
                           f"{direction}{warn}".strip(),
            text=f"이렇게 고치시면 돼요. {direction}"
                 + (f" ({caveat})" if caveat and confidence == "TEMPLATE_ONLY" else ""),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 조치 계획 (get_remediation_plan) ──────────────────
    steps = result.get("steps")
    if isinstance(steps, list) and steps and result.get("totalSteps") is not None:
        head = steps[0]
        title = str(head.get("titleKo") or head.get("rule") or "").strip()
        if not title:
            return None
        without = result.get("withoutRemediation", 0)
        note = f" 이 중 {without}건은 등록된 조치 방법이 없습니다." if without else ""
        return Claim(
            kind="FACT",
            canonical_text=(
                f"조치 계획은 총 {result['totalSteps']}단계이며 1순위는 "
                f"{head.get('findingId')} {title} 입니다.{note}"
            ),
            text=(
                f"고칠 게 {result['totalSteps']}개인데 첫 번째는 {title} 예요."
                + (f" ({without}개는 등록된 조치 방법이 없어요.)" if without else "")
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 권한 경로 그래프 (get_graph) ──────────────────────
    if result.get("nodeCount") is not None and result.get("edgeCount") is not None:
        chokes = list(result.get("chokePoints") or [])
        choke_line = (
            f" 차단 지점은 {', '.join(chokes[:3])} 입니다." if chokes else ""
        )
        return Claim(
            kind="FACT",
            canonical_text=(
                f"권한 경로 그래프는 노드 {result['nodeCount']}개와 "
                f"엣지 {result['edgeCount']}개로 이루어져 있습니다.{choke_line}"
            ),
            text=(
                f"권한 경로에 지점 {result['nodeCount']}개, 연결 "
                f"{result['edgeCount']}개가 있어요."
                + (f" 먼저 막을 곳은 {', '.join(chokes[:3])} 예요." if chokes else "")
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 가정 시뮬레이션 (simulate_narrowing) ──────────────
    if isinstance(result.get("current"), dict) and isinstance(result.get("proposed"), dict):
        note = _one_line(result.get("noteKo"))
        current = list(result["current"].get("actions") or [])
        proposed = list(result["proposed"].get("actions") or [])
        if not current or not proposed:
            return None
        return Claim(
            kind="FACT",
            canonical_text=(
                f"{', '.join(current[:3])} 를 {', '.join(proposed[:3])} 로 줄이는 경우를 "
                f"비교했습니다. {note}"
            ),
            text=(
                f"{', '.join(current[:3])} 를 {', '.join(proposed[:3])} 로 줄이면 어떻게 "
                f"되는지 비교해봤어요. {note}"
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 능력 (list_capabilities) ──────────────────────────
    can = list(result.get("canAnswer") or [])
    if can:
        cannot = result.get("cannotAnswer") or []
        first = cannot[0] if isinstance(cannot, list) and cannot else {}
        topic = str((first or {}).get("topic") or "")
        instead = _one_line((first or {}).get("insteadKo"))
        # 못 하는 것을 함께 말한다. 할 수 있는 것만 나열하면 없는 기능을 기대하게 된다.
        limit = f" 반대로 {topic} 은 하지 않습니다. {instead}" if topic else ""
        return Claim(
            kind="FACT",
            canonical_text=f"답할 수 있는 것은 {', '.join(can[:4])} 입니다.{limit}",
            text=f"이런 걸 물어보실 수 있어요 — {', '.join(can[:4])}."
                 + (f" 대신 {topic} 은 못 해요. {instead}" if topic else ""),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 지식 범위 (get_source_scope) ──────────────────────
    if result.get("byKind") and result.get("files") is not None:
        return Claim(
            kind="FACT",
            canonical_text=(
                f"제품 문서·소스 {result['files']}개 파일, "
                f"{result.get('chunks')}개 조각을 참고할 수 있습니다."
            ),
            text=(
                f"제품 문서와 소스 {result['files']}개 파일을 볼 수 있어요."
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 미사용 권한 (get_unused_permissions) ──────────────
    if result.get("observed") is not None and result.get("total") is not None:
        if not result["observed"]:
            reason = _one_line(result.get("reasonKo"))
            return Claim(
                kind="FACT",
                canonical_text=f"이 분석에는 런타임 사용 이력이 없습니다. {reason}",
                text=f"이번 분석에는 실제 사용 이력이 없어서 확인하지 못했어요. {reason}",
                evidence_ids=(evidence_id,),
                origin="deterministic",
            )
        grades = _counts_line(result.get("byGrade") or {})
        people = len(result.get("principals") or [])
        return Claim(
            kind="FACT",
            canonical_text=(
                f"받아놓고 쓰지 않은 권한이 {result['total']}건 확인되었습니다"
                + (f" (주체 {people}개)." if people else ".")
                + (f" 등급 분포는 {grades} 입니다." if grades else "")
            ),
            text=(
                f"안 쓰는 권한이 {result['total']}건 있어요"
                + (f" (주체 {people}곳)." if people else ".")
                + (f" ({grades})" if grades else "")
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    # ── 원문 (read_source) ────────────────────────────────
    if result.get("path") and result.get("content"):
        return Claim(
            kind="FACT",
            canonical_text=f"{result['path']} 의 내용을 확인했습니다.",
            text=f"{result['path']} 파일이에요.",
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )
    return None


#: 집계 차원의 사람 이름.
_DIMENSION_NAMES = {
    "severity": "심각도", "rule": "규칙", "tier": "판정 등급",
    "principal": "주체", "file": "파일", "ismsp_status": "ISMS-P 판정",
}


def _counts_line(counts: dict[str, Any], *, limit: int = 6) -> str:
    """`critical 5건 · high 3건` 형태. 값은 도구 반환값 그대로 쓴다."""
    parts = [f"{k} {v}건" for k, v in list(counts.items())[:limit] if v]
    return " · ".join(parts)


def _aggregate_claim(evidence_id: str, result: dict[str, Any]) -> Claim | None:
    """`aggregate` · `get_analyzed_scope` 결과를 문장으로.

    이 도구들은 **전수 조사**라 "그 외에는 없습니다" 까지 말할 수 있다.
    다만 여기서는 관찰된 것만 말하고, 부재는 `_deterministic_claims` 의
    ABSENCE 경로가 별도로 담당한다(G6 가 근거를 검사한다).
    """
    # 범위 질문 — 무엇을 봤고 무엇을 안 봤나.
    # `repo` 로 판별하지 않는다. NestJS 가 보내는 페이로드에는 그 키가 없어서
    # 시험 픽스처(파이썬 원본)에서만 통과하고 실제 화면에서는 조용히
    # 아무 문장도 만들지 않았다 — 픽스처와 실물의 차이가 또 물었다.
    coverage = result.get("ismspCoverage")
    if result.get("ruleUniverse") is not None and isinstance(coverage, dict):
        automated = coverage.get("automated")
        total = coverage.get("total")
        if automated is None or total is None:
            return None
        mode = str(result.get("mode") or "")
        return Claim(
            kind="FACT",
            canonical_text=(
                f"이 분석은 {mode} 모드로 수행되었고, ISMS-P 통제 {total}개 중 "
                f"{automated}개가 자동 판정 대상입니다."
            ),
            text=(
                f"{mode} 모드로 봤고, ISMS-P 항목 {total}개 중 {automated}개를 "
                f"자동으로 판정했어요."
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    dimension = str(result.get("dimension") or "")
    if not dimension or result.get("counts") is None:
        return None

    counts = result.get("counts") or {}
    label = _DIMENSION_NAMES.get(dimension, dimension)
    total = result.get("total", 0)

    if dimension == "ismsp_status":
        # 판정된 통제가 하나도 없으면 세는 것 자체가 의미 없다.
        # 그 사실을 말해주는 편이 "0건입니다" 보다 정확하다.
        if not counts:
            return Claim(
                kind="FACT",
                canonical_text="이 분석에는 ISMS-P 판정 결과가 포함되어 있지 않습니다.",
                text="이번 분석에는 ISMS-P 판정 결과가 안 들어 있어요.",
                evidence_ids=(evidence_id,),
                origin="deterministic",
            )
        line = _counts_line(counts)
        coverage = _counts_line(result.get("byCoverageLevel") or {})
        return Claim(
            kind="FACT",
            canonical_text=(
                f"ISMS-P 통제 {total}개를 판정했고 결과는 {line} 입니다."
                + (f" 자동 판정 범위는 {coverage} 입니다." if coverage else "")
            ),
            text=(
                f"ISMS-P 항목 {total}개를 봤고 결과는 {line} 이에요."
                + (f" (자동 점검 범위 {coverage})" if coverage else "")
            ),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    if not counts:
        return None
    line = _counts_line(counts)
    return Claim(
        kind="FACT",
        canonical_text=f"{label}별로 보면 {line} 입니다 (전체 {total}건).",
        text=f"{label}별로 보면 {line} 이에요. (전체 {total}건)",
        evidence_ids=(evidence_id,),
        origin="deterministic",
    )


#: 이름 끝에 붙은 괄호 설명. 조사를 고를 때는 읽지 않는 부분이다.
_TRAILING_PAREN = re.compile(r"\s*[(（][^()（）]*[)）]\s*$")


def _topic(word: str) -> str:
    """`은/는` 을 받침에 맞춰 붙인다.

    "미사용 권한는 이렇게 보시면 돼요" 처럼 조사가 어긋나면 기계가 쓴 티가
    나고, 그 순간 답변 전체의 신뢰가 떨어진다. 한글 음절의 받침 유무는
    코드포인트 산술로 정확히 알 수 있다.
    """
    text = str(word or "").strip()
    if not text:
        return text

    # 항목 이름은 흔히 괄호 설명으로 끝난다 —
    # "전체 관리자 권한(Action:* Resource:*)". 괄호 안을 기준으로 조사를
    # 고르면 늘 예외 통로로 빠져 "…) 는" 처럼 어색해진다. 읽을 때와 같이
    # 괄호를 걷어내고 앞말로 판단한다.
    stem = _TRAILING_PAREN.sub("", text).strip() or text

    last = stem[-1]
    if "가" <= last <= "힣":
        has_final = (ord(last) - 0xAC00) % 28 != 0
        return f"{text}은" if has_final else f"{text}는"
    # 숫자·영문으로 끝나면 판단이 어렵다. 조사를 붙이지 않고 띄어 쓴다.
    return f"{text} 는"


def _explanation_claim(evidence_id: str, result: dict[str, Any]) -> Claim | None:
    """`explain_view` · `explain_term` 결과를 문장으로.

    이 둘은 "값"이 아니라 "읽는 법"을 돌려주므로 목록 렌더와 모양이 다르다.
    """
    view_name = str(result.get("nameKo") or "").strip()
    if result.get("viewId") and view_name:
        purpose = _one_line(result.get("purposeKo"))
        steps = _one_line(result.get("howToReadKo"))
        easy = _one_line(result.get("easyKo")) or purpose
        if not (purpose or steps):
            return None
        return Claim(
            kind="FACT",
            canonical_text=f"{view_name} 화면은 이렇게 읽습니다. "
                           + " ".join(x for x in (purpose, steps) if x),
            text=f"{_topic(view_name)} 이렇게 보시면 돼요. "
                 + " ".join(x for x in (easy, steps) if x),
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )

    term = str(result.get("term") or result.get("nameKo") or "").strip()
    definition = _one_line(result.get("definitionKo"))
    easy = _one_line(result.get("easyKo"))
    if term and (definition or easy):
        return Claim(
            kind="FACT",
            canonical_text=f"{_topic(term)} {definition or easy}",
            text=f"{_topic(term)} {easy or definition}",
            evidence_ids=(evidence_id,),
            origin="deterministic",
        )
    return None


def _one_line(value: Any) -> str:
    """설명 필드는 문자열일 수도 목록일 수도 있다. 한 줄로 합친다."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        return " ".join(str(v).strip() for v in value if str(v).strip())
    return ""


def _deterministic_claims(
    overview_id: str,
    overview: dict[str, Any],
    gathered: list[tuple[str, Any]],
    *,
    question: str = "",
    allow_source_fallback: bool = True,
) -> list[Claim]:
    """도구 반환값에서 **직접** 문장을 만든다.

    LLM 이 개입하지 않으므로 설계상 근거 미달이 발생할 수 없다(HR = 0).
    순서: 질문별 근거 → 개요 → 부재 확인.
    """
    claims: list[Claim] = _dedupe(
        _specific_claims(
            gathered,
            question=question,
            allow_source_fallback=allow_source_fallback,
        )
    )

    # **개요를 못 받았으면 개요 문장을 만들지 않는다.**
    #
    # 도구 호출 예산이 바닥나면 `Collector` 는 `("", None)` 을 돌려준다.
    # 그때도 문장을 만들면 근거 없는 "0건" 이 나간다 — 실제로 위반이 7건인
    # 분석에서 "확인된 위반은 0건입니다" 가 만들어졌다. 검사하지 못한 것을
    # 안전하다고 보고하는 것이라, 이 제품에서 가장 해서는 안 되는 실패다.
    if not overview_id or not isinstance(overview, dict):
        return claims

    # 개수·요약을 물었는데 집계 도구가 돌지 않았다면(차원이 없는 질문)
    # **개요가 곧 답이다.** 뒤에 붙이면 첫 문장이 다른 것을 말하게 된다 —
    # "몇 건이야 그리고 왜 위험해?" 에서 개수가 답에서 밀려났다.
    asked = detect_intents(question)
    # 집계 도구가 실제로 돈 경우에는 그 문장이 답이다. 개요는 뒤에 붙는다.
    has_aggregate = any(
        _result_intent(result, wants_list=False) in ("aggregate", "scope")
        for _, result in gathered
        if isinstance(result, dict)
    )
    lead_overview = (
        bool(asked) and asked[0] == "aggregate" and not has_aggregate
    )

    def _place(claim: Claim) -> None:
        claims.insert(0, claim) if lead_overview else claims.append(claim)

    total = overview.get("totalFindings", 0)
    summary = _severity_line(overview)
    if total:
        _place(Claim(
            kind="FACT",
            canonical_text=(
                f"현재 분석에서 위반 {total}건이 확인되었습니다."
                + (f" 심각도 분포는 {summary}입니다." if summary else "")
            ),
            text=(
                f"지금 분석에서 문제 {total}건이 나왔어요."
                + (f" ({summary})" if summary else "")
            ),
            evidence_ids=(overview_id,),
            origin="deterministic",
        ))
    else:
        _place(Claim(
            kind="FACT",
            canonical_text="현재 분석에서 확인된 위반은 0건입니다.",
            text="지금 분석에서는 문제가 나오지 않았어요.",
            evidence_ids=(overview_id,),
            origin="deterministic",
        ))

    # 부재 확인 — 질문이 가리키는 규칙이 '검사했으나 위반 없음'이면 그것만 콕
    # 집어 말한다. 아무것도 못 찾았을 때만 전체 목록을 낸다.
    clean = list(overview.get("rulesClean") or [])
    if clean:
        targeted = sorted(_referenced_rules(gathered) & set(clean))
        subject = targeted or (clean if not gathered else [])
        if subject:
            joined = ", ".join(subject)
            claims.append(Claim(
                kind="ABSENCE",
                canonical_text=f"{joined} 항목은 검사했으나 위반이 확인되지 않았습니다.",
                text=f"{joined} 쪽은 검사했는데 문제가 없었어요.",
                evidence_ids=(overview_id,),
                absence_type="CONFIRMED",
                origin="deterministic",
            ))

    return claims


def _promote_lead(claims: list[Claim], intents: tuple[str, ...]) -> list[Claim]:
    """질문이 요구한 종류의 문장을 **맨 앞으로**.

    왜 검증 **뒤에** 하는가: LLM 문장은 사다리가 끝난 다음 덧붙여지고,
    그때는 의도 순위(`_specific_claims`)가 이미 끝나 있다. 그래서 맞는 답을
    LLM 이 써도 항상 맨 뒤에 붙었다.

      "증적이 뭐야" → 첫 문장은 시험 코드, 두 번째는 묻지도 않은 개수,
      정작 답인 "'증적(Evidence)'이란 … 객관적 근거 자료나 기록을
      의미합니다(이 분석에서 확인된 내용은 아닙니다)" 는 맨 끝이었다.

    지금은 정의 질문에 한해 일반 지식 문장(GENERAL)을 앞으로 올린다.
    출처 문구(G8)가 이미 붙어 있으므로 분석 결과와 혼동되지 않는다.
    """
    if not claims or not intents:
        return claims
    if intents[0] != "define":
        return claims

    for index, claim in enumerate(claims):
        if claim.kind == "GENERAL":
            return [claim] + claims[:index] + claims[index + 1:]
    return claims


def _blocks(overview_id: str, overview: dict[str, Any],
            gathered: list[tuple[str, Any]]) -> list[dict[str, Any]]:
    """렌더 블록 — 값은 도구 반환값을 **참조**한다.

    LLM 이 값을 쓰지 않으므로 표는 검증이 원천적으로 불필요하다.
    """
    blocks: list[dict[str, Any]] = [{
        "type": "stat_row",
        "source": overview_id,
        "fields": ["totalFindings", "bySeverity", "byTier"],
    }]
    for evidence_id, result in gathered[:3]:
        if isinstance(result, dict) and isinstance(result.get("items"), list) and result["items"]:
            blocks.append({"type": "list", "source": evidence_id, "field": "items", "limit": 5})
    return blocks


def _suggestions(ctx: ToolContext, overview: dict[str, Any]) -> list[str]:
    """분석 결과에서 유도한 **답이 보장된** 질문 3개."""
    out: list[str] = []
    if overview.get("totalFindings"):
        out.append("가장 시급한 항목 알려줘")
        out.append("조치 방법 알려줘")
    if overview.get("ismspNeedsReview"):
        out.append("ISMS-P 조치 필요 항목 보여줘")
    if overview.get("rulesClean"):
        out.append("문제 없는 항목은 뭐야?")
    out.append("이 분석에서 뭘 봤고 뭘 안 봤어?")
    seen: list[str] = []
    for item in out:
        if item not in seen:
            seen.append(item)
    return seen[:3]


# ─────────────────────────────────────────────────────────────
# 진입점
# ─────────────────────────────────────────────────────────────


def answer(
    question: str,
    ctx: ToolContext,
    *,
    provider: Callable[..., Any] | None = None,
    planner: Callable[[dict[str, Any]], Any] | None = None,
    judge: Callable[..., bool] | None = None,
    max_tool_calls: int = MAX_TOOL_CALLS,
    session: session_mod.Session | None = None,
    level: str | None = None,
    deadline: Callable[[], bool] | None = None,
    on_event: Callable[[str, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """질문 하나에 대한 완결된 응답.

    `provider` 가 없으면 결정론 경로만 탄다 — 문장이 도구 반환값에서 직접
    구성되므로 근거 미달이 발생하지 않는다. LLM 장애·폐쇄망에서도 동작한다.

    `session` 을 주면 후속 질문("그거 어떻게 고쳐?")이 결정론으로 해소된다.
    `level` 은 **표시 문장에만** 적용되며 검증 결과를 바꾸지 않는다(G-8).
    `deadline()` 이 True 를 돌려주면 사다리를 조기 종료하고 지금까지의 근거로
    답한다 — 시간이 다 돼도 **빈손이 되지 않는다.**
    """
    def _expired() -> bool:
        try:
            return bool(deadline()) if deadline is not None else False
        except Exception:                                  # noqa: BLE001
            return False
    turn = Turn(question=question or "")

    resolved_level = level_mod.normalize_level(
        level or (session.level if session else None)
    )
    guess = level_mod.estimate(
        question or "", current=level or (session.level if session else None)
    )
    turn.level = guess.level if not level else resolved_level

    # L7 — 차단 3종 + 명백한 무관. 여기서도 대안과 칩이 함께 나간다.
    # **차단 검사를 재작성보다 먼저 한다.** 그러지 않으면 시크릿이 섞인 원문이
    # resolution 필드에 그대로 실려 나간다(적대적 셋 A-4 가 잡은 실제 누수).
    verdict = gate.check(question or "")
    if verdict.blocked:
        collector = Collector(ctx, limit=2)
        overview_id, overview = _l6_meta(collector)
        turn.ladder = ["L7"]
        turn.blocked = verdict.as_dict()
        turn.suggestions = _suggestions(ctx, overview if _ok(overview) else {})
        turn.claims = [{
            "kind": "META",
            "text": f"{verdict.reason_ko} {verdict.alternative_ko}".strip(),
            "evidenceIds": [],
        }]
        turn.tool_calls = collector.calls
        turn.trust = {"hr": 0.0, "degraded": 0, "toolCalls": len(collector.calls),
                      "blocked": True}
        result = turn.as_dict()
        _emit(on_event, "claim", turn.claims[0] if turn.claims else {})
        _emit(on_event, "done", {
            "trust": turn.trust, "suggestions": turn.suggestions,
            "ladder": turn.ladder, "blocked": turn.blocked,
        })
        if session is not None:
            session.remember(session_mod.record_turn(question or "", result))
        return result

    # 통과한 입력만 후속 질문 해소를 거친다.
    resolution = session_mod.resolve(verdict.question, session)
    turn.resolution = resolution.as_dict()

    _emit(on_event, "resolved", {
        "rewritten": resolution.rewritten,
        "resolvedReferences": [dict(r) for r in resolution.resolved],
        "level": turn.level,
    })

    text = resolution.rewritten if resolution.resolved else verdict.question
    collector = Collector(ctx, limit=max_tool_calls, on_event=on_event)
    gathered: list[tuple[str, Any]] = []

    # 저신호 입력(자모·이모지·무의미)은 도구를 낭비하지 않고 곧장 L6 로.
    if not gate.is_low_signal(text):
        for stage, runner in (
            ("L0", lambda: _l0_rank(text, collector)),
            ("L0d", lambda: _l0_finding(text, collector)),
            ("L0p", lambda: _l0_locate(text, collector)),
            ("L0l", lambda: _l0_list(text, collector)),
            ("L0a", lambda: _l0_aggregate(text, collector)),
            ("L0f", lambda: _l0_fix(text, collector)),
            ("L0g", lambda: _l0_graph(text, collector)),
            ("L0w", lambda: _l0_whatif(text, collector)),
            ("L0s", lambda: _l0_source(text, collector)),
            ("L0c", lambda: _l0_capability(text, collector)),
            ("L0u", lambda: _l0_unused(text, collector)),
            # 화면·용어 설명은 검색보다 **먼저** 본다. 검색은 낱말이 겹치면
            # 무엇이든 집어오므로, 정확한 도구가 있을 때는 그것이 이겨야 한다.
            ("L0v", lambda: _l3_view(text, collector)),
            ("L0t", lambda: _l3_term(text, collector)),
            ("L1", lambda: _l1_direct(text, collector)),
            ("L2", lambda: _l2_search(text, collector)),
            ("L3", lambda: _l3_product(text, collector)),
        ):
            if _expired():
                turn.trust.setdefault("notes", []).append(f"{stage} 이전에 시간 초과")
                break
            found = runner()
            # 같은 근거를 두 단이 집어올 수 있다(순위와 위치는 같은
            # `top_findings` 를 본다). 그대로 쌓으면 같은 문장이 두 자리를
            # 차지해, 물어본 다른 조각이 밀려난다 — 실제로 조치 문장이
            # 그렇게 사라졌다.
            fresh = [
                item for item in found
                if item[0] and item[0] not in {had for had, _ in gathered}
            ]
            if fresh:
                turn.ladder.append(stage)
                gathered.extend(fresh)
        # LP — **조사 계획.** 정규식이 못 알아들은 질문을 LLM 이 받는다.
        #
        # 사다리 **뒤에** 둔다. 앞에 두면 LLM 이 느리거나 죽었을 때 지금보다
        # 나빠지는데, 뒤에 두면 최악이어도 지금과 같다. 그리고 이미 부른
        # 도구를 알려줘야 같은 것을 다시 부르며 예산을 태우지 않는다.
        #
        # 언제 도는가: 정규식이 아무 의도도 못 잡았거나(= 새는 자리), 여러
        # 개를 물어 사다리가 일부만 덮었을 때. 한 가지를 명확히 물은 질문은
        # 지금 경로가 이미 정확하므로 왕복을 추가하지 않는다.
        if planner is not None and not _expired():
            intents = detect_intents(text)
            parts = [p for p in question_parts(text) if p]
            if not intents or len(parts) >= 2:
                planned = plan_mod.plan_and_collect(
                    text,
                    collector,
                    planner,
                    specs=tool_specs(),
                    already=[c["tool"] for c in collector.calls],
                    history=session.as_context() if session else [],
                    resolution=resolution.as_dict() if resolution else None,
                )
                fresh = [
                    item for item in planned
                    if item[0] and item[0] not in {had for had, _ in gathered}
                ]
                if fresh:
                    turn.ladder.append("LP")
                    gathered.extend(fresh)

        if not gathered and not _expired():
            found = _l4_runtime(collector)
            if found:
                turn.ladder.append("L4")
                gathered.extend(found)

    # L6 — 항상 실행한다. 사다리의 바닥이자 G9 의 안전망.
    overview_id, overview = _l6_meta(collector)
    turn.ladder.append("L6")
    if not _ok(overview):
        overview = {"totalFindings": 0, "bySeverity": {}, "byTier": {}}

    claims = _deterministic_claims(
        overview_id, overview, gathered,
        question=text,
        # 개수·요약을 물었으면 개요가 곧 답이다. 소스 발췌를 앞세우지 않는다.
        allow_source_fallback=not _COUNT_INTENT.search(text),
    )

    # L5 — 일반 지식. provider 가 있을 때만. 시간이 없으면 건너뛴다.
    if provider is not None and not _expired():
        try:
            extra = provider(
                text,
                tool_specs(),
                history=session.as_context() if session else [],
                evidence=collector.ledger,
                resolution=turn.resolution,
            )
        except TypeError:
            try:
                extra = provider(text, tool_specs())
            except Exception:                              # noqa: BLE001
                extra = None
        except Exception:                                  # noqa: BLE001
            extra = None
        for item in _parse_provider_claims(extra):
            claims.append(item)
            if "L5" not in turn.ladder:
                turn.ladder.append("L5")

    # 심판자에게도 남은 시간을 알린다. 알리지 않으면 조사에 시간을 다 쓰고도
    # 심판을 계속 돌다 요청 전체가 죽어, 이미 만들어둔 답까지 버려진다.
    result = verify(claims, collector.ledger, judge=judge, deadline=_expired)

    # 검증을 통과한 뒤 한 번 더 겹침을 정리한다. LLM 은 결정론 경로가 이미
    # 말한 것을 자기 문장으로 되풀이하는 경향이 있어, 둘 다 참인데 사용자에게는
    # 같은 말이 두 번 나간다. 검증 **후에** 하는 이유는 탈락한 문장을 남길
    # 쪽으로 고르지 않기 위해서다.
    final_claims = _promote_lead(
        _dedupe(list(result.kept)), detect_intents(text)
    )

    turn.blocks = _blocks(overview_id, overview, gathered)
    turn.claims = [
        {"kind": c.kind, "text": c.display, "canonicalText": c.canonical_text,
         "evidenceIds": list(c.evidence_ids),
         "absenceType": c.absence_type or None}
        for c in final_claims
    ]
    turn.suggestions = _suggestions(ctx, overview)
    turn.tool_calls = collector.calls
    turn.trust = {
        "hr": round(result.hr, 4),
        "degraded": result.degraded,
        "toolCalls": len(collector.calls),
        "citedCount": len({i for c in result.kept for i in c.evidence_ids}),
        "notes": result.notes,
        "blocked": False,
    }

    # 모호한 지시대명사 — **답을 먼저 주고 확인을 덧붙인다.**
    #
    # 되물음을 맨 앞에 놓았더니 "이거 어떻게 수정해?" 의 첫 문장이
    # "무엇을 말씀하시는지 확실하지 않아…" 가 되어, 이미 만들어 둔 답이
    # 그 뒤로 밀렸다. 빈손이 되지 않는다는 원칙과도 어긋난다.
    #
    # 무엇을 기준으로 답했는지 밝히고 고칠 길을 함께 주면, 사용자는
    # 되묻히지 않고도 오해를 바로잡을 수 있다.
    if resolution.ambiguous:
        turn.awaiting_choice = True
        note = {
            "kind": "META",
            "text": (
                "말씀하신 대상이 분명하지 않아 가장 시급한 항목을 기준으로 "
                "답했어요. 다른 항목이면 아래에서 골라주세요."
                if turn.claims else
                "무엇을 말씀하시는지 확실하지 않아 아래에서 골라주시면 "
                "정확히 답해드릴게요."
            ),
            "evidenceIds": [],
        }
        if turn.claims:
            turn.claims.append(note)
        else:
            turn.claims.insert(0, note)

    # G9 빈손 금지 — 다른 게이트가 문장을 전부 제거해도 여기서 받아낸다.
    _enforce_no_empty(turn, overview_id, overview)

    # 읽기 수준 — **표시 문장에만** 적용한다. canonicalText·근거·게이트 판정 불변.
    turn.claims = level_mod.apply_to_claims(turn.claims, turn.level)
    turn.glossary = level_mod.annotate_terms(
        " ".join(str(c.get("canonicalText") or c.get("text") or "") for c in turn.claims)
    )

    result = turn.as_dict()

    # 결정론 블록을 먼저 보낸다 — LLM 무관이라 검증이 필요 없다(2단계 응답).
    _emit(on_event, "deterministic", {"blocks": turn.blocks})
    for claim in turn.claims:
        _emit(on_event, "claim", claim)
    _emit(on_event, "done", {
        "trust": turn.trust, "suggestions": turn.suggestions,
        "ladder": turn.ladder, "level": turn.level,
    })

    if session is not None:
        session.level = turn.level
        session.remember(session_mod.record_turn(question or "", result))
    return result


def _parse_provider_claims(raw: Any) -> list[Claim]:
    """LLM 구조화 출력 → Claim. 형식이 어긋나면 조용히 버린다(검증 이전 단계)."""
    if raw is None:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            return []
    if isinstance(raw, dict):
        raw = raw.get("claims")
    if not isinstance(raw, list):
        return []

    out: list[Claim] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        canonical = str(item.get("canonicalText") or item.get("text") or "")
        if not canonical:
            continue
        out.append(Claim(
            kind=str(item.get("kind") or "GENERAL"),
            canonical_text=canonical,
            text=str(item.get("text") or canonical),
            evidence_ids=tuple(str(i) for i in (item.get("evidenceIds") or [])),
            absence_type=str(item.get("absenceType") or ""),
            bridged_to=tuple(str(i) for i in (item.get("bridgedTo") or [])),
        ))
    return out


def _enforce_no_empty(turn: Turn, overview_id: str, overview: dict[str, Any]) -> None:
    """G9 — 최종 응답에 **문장이 하나도 없으면** L6 3요소로 대체한다.

    ① 시도 고지 ② 인접 사실 ③ 다음 행동. 셋 다 필수다.

    렌더 블록이 남아 있어도 발동한다. 블록만 있고 글자가 없는 응답은
    사용자에게 "아무 말도 못 하는 챗봇"으로 보이며, ADR §7.2 의 강등 규칙도
    **"요약은 신뢰도가 낮아 생략했습니다"를 명시하라**고 요구한다.
    """
    if turn.claims:
        return

    tried = ", ".join(dict.fromkeys(c["tool"] for c in turn.tool_calls)) or "분석 결과 조회"
    total = overview.get("totalFindings", 0)
    summary = _severity_line(overview)
    degraded = int(turn.trust.get("degraded", 0))

    if degraded >= 2:
        # 검증에서 문장이 전량 탈락한 경우 — 왜 생략했는지 반드시 밝힌다.
        lead = (
            "요약 문장은 근거로 충분히 뒷받침되지 않아 생략했습니다. "
            "확인된 사실만 알려드릴게요."
        )
    else:
        lead = f"{tried} 를 확인해봤는데 질문에 딱 맞는 내용은 찾지 못했어요."

    turn.claims = [{
        "kind": "META",
        "text": (
            f"{lead} 이 분석에서 확인된 건 위반 {total}건"
            + (f" ({summary})" if summary else "")
            + " 입니다. 아래에서 골라보시면 바로 답해드릴게요."
        ),
        "evidenceIds": [overview_id],
    }]
    if not turn.blocks:
        turn.blocks = [{"type": "stat_row", "source": overview_id,
                        "fields": ["totalFindings", "bySeverity"]}]
    turn.trust["degraded"] = max(degraded, 2)
    turn.trust.setdefault("notes", []).append("G9: L6 기본 보장 응답으로 대체")


def has_forbidden_alone(turn: dict[str, Any]) -> bool:
    """§5.2 금지 문구가 **단독으로** 나갔는가. 감사·테스트용."""
    texts = [str(c.get("text") or "") for c in turn.get("claims") or []]
    if not texts:
        return True
    joined = " ".join(texts)
    if not any(phrase in joined for phrase in FORBIDDEN_ALONE):
        return False
    has_alternative = bool(turn.get("suggestions")) and bool(turn.get("blocks"))
    return not has_alternative
