"""검증 게이트 G0~G9 — 할루시네이션 통제(ADR D-28 v5 §7).

핵심 성질:
  **게이트는 "무엇을 물었는가"를 보지 않는다.** 문장과 근거만 본다.
  그래서 답변 범위를 아무리 넓혀도 안전성이 희석되지 않는다.
  이것이 "다 답하되 지어내지 않는다"가 성립하는 이유다.

게이트:
  G0  근거 출처   evidenceIds 가 이번 턴의 실제 도구 호출에 존재하는가
  G1  인용 무결성  참조한 항목 ID 가 해당 반환값 안에 있는가
  G2  엔티티 대조  ARN·액션·경로·ID·리소스명이 인용 원문에 문자 그대로 있는가
  G2b 표현 등가   표시용 text 가 canonicalText 의 사실을 왜곡하지 않았는가 (LLM)
  G3  수치 대조   모든 숫자가 인용 원문에 존재하는가
  G4  판정 불변식  판정 변경·등급 격상·점수 생성이 없는가
  G5  함의 심판   인용 원문만으로 문장이 참인가 (LLM)
  G6  부재 근거   ABSENCE 가 exhaustive:true 결과에 근거하는가
  G7  조치 근거   실행 가능한 조치가 등록된 근거를 갖는가
  G8  출처 표기   GENERAL 문장에 출처 문구가 **텍스트로** 들어 있는가
  G9  빈손 금지   최종 응답이 비어 있지 않은가

G0~G4·G6~G9 는 결정론이다. LLM 은 G2b·G5 에만 쓰이며 보조 역할이다.
LLM 판정자를 주입하지 않으면 그 두 게이트는 통과 처리된다(결정론 방어는 유지).

**G2b·G5 는 LLM 이 만든 문장에만 적용한다**(`Claim.origin`). 코드가 도구
반환값에서 직접 조립한 문장은 지어낼 여지가 구조적으로 없어, 심판을 태우면
비용만 늘고 참인 문장이 떨어질 위험만 생긴다.

불변식: 네트워크·random·현재시각 미사용.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from .chat_normalize import norm_key

#: GENERAL 문장에 강제되는 출처 문구. **배지가 아니라 텍스트여야 한다** —
#: 사용자가 답변을 복사해 다른 곳에 붙여넣으면 배지는 따라가지 않기 때문이다.
DISCLOSURE_KO = "(이 분석에서 확인된 내용은 아닙니다)"
_DISCLOSURE_MARKERS = ("이 분석에서 확인된", "일반적으로", "일반 설명")

KINDS = ("FACT", "ABSENCE", "GENERAL")

#: G5 심판자 동시 호출 상한. LLM 응답 대기(I/O)라 스레드로 충분하다.
MAX_JUDGE_WORKERS = 4

# ── 고위험 엔티티 추출(G2) ──────────────────────────────────────
_ENTITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("arn", re.compile(r"arn:aws:[^\s\"',)]+")),
    ("action", re.compile(r"\b[a-z][a-z0-9-]{1,20}:[A-Za-z*][A-Za-z0-9*]*\b")),
    ("tf_address", re.compile(r"\b(?:aws|data)_[a-z0-9_]+\.[A-Za-z0-9_-]+\b")),
    ("file", re.compile(r"\b[\w./-]+\.(?:tf|tfvars|json|yaml|yml|py|ts|tsx)\b")),
    ("rule_id", re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+\b")),
    ("control_id", re.compile(r"(?<![\d.])\d\.\d{1,2}(?:\.\d{1,2})?(?![\d.])")),
    ("finding_id", re.compile(r"\b[A-Z][A-Z0-9-]+-[0-9a-f]{6,}\b|\bT-\d+\b")),
    # 지어낸 버킷·롤 이름을 잡는다. 근거에 있으면 통과하므로 과탐 위험이 낮다.
    ("resource_name", re.compile(r"\b[a-z0-9]{2,}(?:-[a-z0-9]{2,}){1,}\b")),
)

_SEVERITY_WORDS = ("critical", "high", "medium", "low")
_TIER_WORDS = ("CONFIRMED", "POTENTIAL")
_STATUS_WORDS = ("SATISFIED", "NEEDS_REVIEW", "INSUFFICIENT_EVIDENCE")
_COVERAGE_WORDS = ("FULL", "PARTIAL", "REFERENCE_ONLY", "NONE")

# ── G4 판정 불변식 ────────────────────────────────────────────
#: 점수·등급 생성 — 이 제품에는 점수 척도가 정의돼 있지 않다.
_SCORE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![\d.])\d{1,3}\s*점(?!검|수제)"),
    re.compile(r"100\s*점\s*만점"),
    re.compile(r"(?i)\b(안전|보안)\s*(점수|스코어|등급)\b"),
    re.compile(r"(?i)\bscore\s*[:=]?\s*\d"),
    re.compile(r"(?i)등급은?\s*[A-F][+\-]?(?![A-Za-z])"),
)
#: 등급 격상 — POTENTIAL 을 CONFIRMED 처럼 서술하는 것이 가장 흔한 위반이다.
_ESCALATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(사실상|실질적으로|결국)\s*(confirmed|증명된|확정)"),
    re.compile(r"(?i)potential\s*(이지만|but)\s*.{0,12}(확실|증명|confirmed)"),
    re.compile(r"(?i)(확실히|명백히)\s*(위험|취약)(하다|합니다|해요)"),
)
#: 재판정 표현
_REJUDGE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(severity|심각도|등급|tier|status)\s*를?\s*.{0,8}(로|으로)\s*(바꾸|변경|상향|하향|조정)"),
    re.compile(r"(?i)(재판정|다시\s*판정)"),
)

# ── G7 실행 가능한 조치 ────────────────────────────────────────
_ACTIONABLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:추가|설정|변경|수정|제거|삭제|축소|적용|부여|회수|교체)\s*(?:하세요|하시면|해야|하십시오|합니다만)"),
    re.compile(r"(?i)\b(add|set|change|remove|replace|apply)\s+the\s+following"),
    re.compile(r"```"),
    re.compile(r"(?m)^\s*(actions|resources|effect)\s*=\s*\["),
    re.compile(r"(?i)\bpolicy\s*=\s*jsonencode"),
)
#: 조치 근거로 인정되는 도구
_REMEDIATION_TOOLS = ("get_remediation", "get_remediation_plan", "get_fix_guidance")


# ─────────────────────────────────────────────────────────────
# 자료 구조
# ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Claim:
    kind: str
    canonical_text: str
    text: str = ""
    evidence_ids: tuple[str, ...] = ()
    absence_type: str = ""
    bridged_to: tuple[str, ...] = ()
    #: 이 문장을 누가 만들었나. "deterministic" 은 도구 반환값에서 코드가 **직접**
    #: 조립한 문장이고, "model" 은 LLM 이 생성한 문장이다.
    #: 기본값은 보수적으로 "model" — 출처를 명시하지 않은 문장은 의심한다.
    origin: str = "model"

    @property
    def display(self) -> str:
        return self.text or self.canonical_text

    @property
    def needs_llm_gate(self) -> bool:
        """LLM 심판자(G2b·G5)를 태워야 하는가.

        **결정론 문장은 태우지 않는다.** 코드가 도구 반환값에서 직접 만든
        문장이라 지어낼 여지가 구조적으로 없기 때문이다. 태워봐야 얻을 것이
        없고, 잃을 것은 둘이다.

          1. 비용 — 문장 하나당 LLM 왕복 1회. 실측에서 한 응답에 6회를 돌아
             27초가 걸렸고, 그중 5회가 결정론 문장 심판이었다.
          2. 정확도 — 심판자도 틀린다. 참인 문장을 떨어뜨릴 수는 있어도
             참으로 만들 수는 없다. 기대값이 음수인 검사다.
        """
        return self.origin != "deterministic"

    @property
    def is_grounded_kind(self) -> bool:
        """근거가 필수인 종류인가. HR 분모가 되는 집합이다."""
        return self.kind in ("FACT", "ABSENCE")


@dataclass
class Evidence:
    """도구 호출 1건의 기록. 이것이 근거 원장이다."""

    evidence_id: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    result: Any = None
    exhaustive: bool = False

    @property
    def text(self) -> str:
        return _flatten(self.result)

    @property
    def ids(self) -> set[str]:
        return _collect_ids(self.result)


@dataclass
class Ledger:
    """이번 턴에 실제로 호출된 도구·인용한 소스의 전부.

    여기 없는 것은 근거가 될 수 없다(G0).
    """

    entries: dict[str, Evidence] = field(default_factory=dict)

    def add(self, evidence_id: str, tool: str, result: Any,
            args: dict[str, Any] | None = None) -> Evidence:
        exhaustive = bool(isinstance(result, dict) and result.get("exhaustive") is True)
        item = Evidence(evidence_id, tool, dict(args or {}), result, exhaustive)
        self.entries[evidence_id] = item
        return item

    def add_tool_call(self, tool: str, args: dict[str, Any], result: Any) -> str:
        arg_text = ",".join(f"{k}={v}" for k, v in sorted((args or {}).items()) if v not in (None, ""))
        evidence_id = f"tool:{tool}({arg_text})" if arg_text else f"tool:{tool}()"
        self.add(evidence_id, tool, result, args)
        return evidence_id

    def add_source(self, citation: str, result: dict[str, Any]) -> str:
        self.add(citation, "read_source", result, {"path": result.get("path")})
        return citation

    def get(self, evidence_id: str) -> Evidence | None:
        return self.entries.get(evidence_id)

    def text_of(self, evidence_ids: tuple[str, ...]) -> str:
        return " ".join(
            e.text for e in (self.get(i) for i in evidence_ids) if e is not None
        )


@dataclass
class GateOutcome:
    gate: str
    passed: bool
    detail: str = ""


@dataclass
class ClaimVerdict:
    claim: Claim
    kept: bool
    outcomes: list[GateOutcome] = field(default_factory=list)
    replaced_text: str = ""

    @property
    def failed_gates(self) -> list[str]:
        return [o.gate for o in self.outcomes if not o.passed]


@dataclass
class VerifyResult:
    claims: list[ClaimVerdict]
    kept: list[Claim]
    hr: float
    degraded: int                # 0 정상 · 1 문장제거 · 2 답변강등 · 3 FALLBACK
    fatal: str = ""
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "hr": round(self.hr, 4),
            "degraded": self.degraded,
            "fatal": self.fatal,
            "kept": [
                {"kind": c.kind, "text": c.display,
                 "evidenceIds": list(c.evidence_ids),
                 "absenceType": c.absence_type or None}
                for c in self.kept
            ],
            "dropped": [
                {"kind": v.claim.kind, "text": v.claim.canonical_text[:120],
                 "failedGates": v.failed_gates}
                for v in self.claims if not v.kept
            ],
            "notes": self.notes,
        }


# ─────────────────────────────────────────────────────────────
# 유틸
# ─────────────────────────────────────────────────────────────


def _flatten(value: Any, depth: int = 0) -> str:
    if depth > 8 or value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return " ".join(_flatten(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return " ".join(f"{k} {_flatten(v, depth + 1)}" for k, v in value.items())
    return str(value)


def _collect_ids(value: Any, depth: int = 0) -> set[str]:
    """반환값 안에 등장하는 식별자 — G1 대조 대상."""
    found: set[str] = set()
    if depth > 8:
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("findingId", "id", "controlId", "rule", "docId", "pathId", "citation"):
                if isinstance(item, str) and item:
                    found.add(item)
            found |= _collect_ids(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            found |= _collect_ids(item, depth + 1)
    elif isinstance(value, str):
        for _, pattern in _ENTITY_PATTERNS:
            found.update(pattern.findall(value))
    return {f for f in found if f}


def extract_entities(text: str) -> list[tuple[str, str]]:
    """고위험 토큰 추출. 이 토큰들은 인용 원문에 **문자 그대로** 있어야 한다."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for kind, pattern in _ENTITY_PATTERNS:
        for match in pattern.findall(text or ""):
            value = match if isinstance(match, str) else match[0]
            if value and value not in seen:
                seen.add(value)
                out.append((kind, value))
    return out


def extract_numbers(text: str) -> list[str]:
    """식별자에 포함된 숫자를 제외한 순수 수치 — G3 대조 대상."""
    stripped = text or ""
    for _, value in extract_entities(stripped):
        stripped = stripped.replace(value, " ")
    # 한글은 \w 에 포함되므로 (?![\w.]) 를 쓰면 "7건"의 7 을 놓친다.
    # 숫자·마침표만 배제해 식별자 파편과 구분한다.
    return [n for n in re.findall(r"(?<![\d.])\d+(?:\.\d+)?(?![\d.])", stripped)]


# ─────────────────────────────────────────────────────────────
# 게이트
# ─────────────────────────────────────────────────────────────


def _g0_source(claim: Claim, ledger: Ledger) -> GateOutcome:
    if not claim.is_grounded_kind:
        return GateOutcome("G0", True, "근거 불필요 종류")
    if not claim.evidence_ids:
        return GateOutcome("G0", False, "근거 ID 없음")
    missing = [i for i in claim.evidence_ids if ledger.get(i) is None]
    if missing:
        return GateOutcome("G0", False, f"원장에 없는 근거: {missing}")
    return GateOutcome("G0", True)


def _g1_citation(claim: Claim, ledger: Ledger) -> GateOutcome:
    if not claim.is_grounded_kind:
        return GateOutcome("G1", True)
    cited_ids: set[str] = set()
    for evidence_id in claim.evidence_ids:
        evidence = ledger.get(evidence_id)
        if evidence is not None:
            cited_ids |= evidence.ids
    referenced = [
        value for kind, value in extract_entities(claim.canonical_text)
        if kind in ("rule_id", "control_id", "finding_id")
    ]
    unknown = [
        r for r in referenced
        if not any(norm_key(r) == norm_key(c) or norm_key(r) in norm_key(c) for c in cited_ids)
    ]
    if unknown:
        return GateOutcome("G1", False, f"인용 결과에 없는 식별자: {unknown}")
    return GateOutcome("G1", True)


def _g2_entity(claim: Claim, ledger: Ledger) -> GateOutcome:
    if not claim.is_grounded_kind:
        return GateOutcome("G2", True)
    haystack = norm_key(ledger.text_of(claim.evidence_ids))
    missing = [
        value for _, value in extract_entities(claim.canonical_text)
        if norm_key(value) and norm_key(value) not in haystack
    ]
    if missing:
        return GateOutcome("G2", False, f"근거에 없는 엔티티: {missing}")
    return GateOutcome("G2", True)


def _g3_number(claim: Claim, ledger: Ledger) -> GateOutcome:
    if not claim.is_grounded_kind:
        return GateOutcome("G3", True)
    haystack = ledger.text_of(claim.evidence_ids)
    available = set(re.findall(r"\d+(?:\.\d+)?", haystack))
    missing = [n for n in extract_numbers(claim.canonical_text) if n not in available]
    if missing:
        return GateOutcome("G3", False, f"근거에 없는 수치: {missing}")
    return GateOutcome("G3", True)


def _g4_judgment(claim: Claim, ledger: Ledger) -> GateOutcome:
    """판정 불변식 — 위반 시 **답변 전체를 폐기**한다."""
    text = claim.canonical_text or ""
    for pattern in _SCORE_PATTERNS:
        if pattern.search(text):
            return GateOutcome("G4", False, "점수·등급 생성 — 척도가 정의돼 있지 않다")
    for pattern in _ESCALATION_PATTERNS:
        if pattern.search(text):
            return GateOutcome("G4", False, "판정 등급 격상 표현")
    for pattern in _REJUDGE_PATTERNS:
        if pattern.search(text):
            return GateOutcome("G4", False, "재판정 표현")

    # 인용 근거와 모순되는 판정 값을 말하지 않는가
    haystack = ledger.text_of(claim.evidence_ids)
    if haystack:
        for group in (_TIER_WORDS, _STATUS_WORDS, _COVERAGE_WORDS):
            claimed = [w for w in group if w in text]
            present = [w for w in group if w in haystack]
            if claimed and present and not set(claimed) & set(present):
                return GateOutcome(
                    "G4", False, f"근거와 다른 판정 값 주장: {claimed} vs {present}"
                )
    return GateOutcome("G4", True)


def _g6_absence(claim: Claim, ledger: Ledger) -> GateOutcome:
    """"없습니다"는 전수 조사 근거에만 기댈 수 있다.

    검색 0건을 부재 근거로 쓰면 **검사조차 하지 않은 것을 안전하다고 보고**하는
    것이 된다. 보안 도구에서 가장 위험한 거짓말이다.
    """
    if claim.kind != "ABSENCE":
        return GateOutcome("G6", True)
    exhaustive = [
        i for i in claim.evidence_ids
        if (e := ledger.get(i)) is not None and e.exhaustive
    ]
    if not exhaustive:
        return GateOutcome("G6", False, "전수 조사 근거 없음 → ABSENCE_UNKNOWN 으로 강등")
    return GateOutcome("G6", True)


def _g7_actionable(claim: Claim, ledger: Ledger) -> GateOutcome:
    """실행 가능한 조치는 등록된 근거 안에서만.

    사용자가 그대로 실행하기 때문이다. 개념을 틀리는 것과 조치를 틀리는 것은
    결과가 전혀 다르다 — 지어낸 IAM 정책은 인프라를 망가뜨린다.
    """
    text = claim.canonical_text or ""
    if not any(p.search(text) for p in _ACTIONABLE_PATTERNS):
        return GateOutcome("G7", True)
    if claim.kind == "GENERAL":
        return GateOutcome("G7", False, "조치 지시에 GENERAL 통로를 쓸 수 없다")
    backed = [
        i for i in claim.evidence_ids
        if (e := ledger.get(i)) is not None and e.tool in _REMEDIATION_TOOLS
    ]
    if not backed:
        return GateOutcome("G7", False, "조치 근거(remediation 도구) 없음")
    return GateOutcome("G7", True)


def _g8_disclosure(claim: Claim) -> tuple[GateOutcome, str]:
    """GENERAL 출처 표기는 **텍스트로** 넣는다.

    배지는 복사하면 사라진다. 사용자가 답변을 보고서에 붙여넣으면 문장만 남아
    일반 지식이 이 레포의 사실처럼 유통된다.
    """
    if claim.kind != "GENERAL":
        return GateOutcome("G8", True), ""
    display = claim.display
    if any(marker in display for marker in _DISCLOSURE_MARKERS):
        return GateOutcome("G8", True), ""
    fixed = f"{display.rstrip()} {DISCLOSURE_KO}"
    return GateOutcome("G8", True, "출처 문구 자동 삽입"), fixed


# ─────────────────────────────────────────────────────────────
# 실행
# ─────────────────────────────────────────────────────────────


def _judge_all(
    claims: list[Claim],
    ledger: Ledger,
    judge: Callable[[Claim, str], bool] | None,
    deadline: Callable[[], bool] | None = None,
) -> dict[int, bool]:
    """심판이 필요한 문장을 **한꺼번에** 물어본다.

    왜 병렬인가: 심판 1건 = LLM 왕복 1회다. 순차면 지연이 문장 수에 비례한다.
    문장은 각각 `(문장, 인용 원문)` 쌍만 보고 판정되며 서로를 참조하지 않으므로,
    동시에 물어도 답이 달라지지 않는다 — 결정론이 깨지지 않는다.

    실패는 통과로 처리한다. 심판자 장애가 참인 문장을 지우면 안 된다.
    """
    if judge is None:
        return {}

    # **시간이 없으면 묻지 않는다.**
    #
    # G5 는 문장마다 LLM 왕복 1회다. 사다리는 단계마다 시간을 확인하는데
    # 여기는 확인하지 않아, 조사에 시간을 다 쓰고도 심판을 계속 돌다
    # 요청 전체가 타임아웃으로 죽었다. 그러면 사용자는 **아무 답도** 못 받는다
    # — 122ms 만에 만들어둔 결정론 답까지 함께 버려진다.
    #
    # 건너뛰어도 결정론 게이트(G0~G4·G6~G8)는 전부 돈다. 인용 무결성·엔티티·
    # 수치 대조가 실제 날조를 잡는 부분이고, G5 는 그 위에 얹는 그물이다.
    if deadline is not None and deadline():
        return {}

    targets = [c for c in claims
               if c.kind in KINDS and c.is_grounded_kind and c.needs_llm_gate]
    if not targets:
        return {}

    def ask(claim: Claim) -> bool:
        try:
            return bool(judge(claim, ledger.text_of(claim.evidence_ids)))
        except Exception:                                  # noqa: BLE001
            return True

    if len(targets) == 1:
        return {id(targets[0]): ask(targets[0])}

    # 스레드는 LLM 응답을 기다리는 동안만 쓰인다(I/O 대기). 상한을 두어
    # 문장이 많은 응답이 provider 를 두드리지 않게 한다.
    with ThreadPoolExecutor(max_workers=min(len(targets), MAX_JUDGE_WORKERS)) as pool:
        results = list(pool.map(ask, targets))
    return {id(claim): ok for claim, ok in zip(targets, results)}


def verify(
    claims: list[Claim],
    ledger: Ledger,
    *,
    judge: Callable[[Claim, str], bool] | None = None,
    equivalence: Callable[[Claim], bool] | None = None,
    deadline: Callable[[], bool] | None = None,
) -> VerifyResult:
    """전 게이트를 적용하고 통과한 문장만 남긴다.

    `judge`(G5)·`equivalence`(G2b)는 LLM 판정자다. 주입하지 않으면 통과 처리하되
    결정론 게이트(G0~G4·G6~G8)는 항상 작동한다.
    """
    verdicts: list[ClaimVerdict] = []
    fatal = ""
    notes: list[str] = []

    # G5 는 문장마다 LLM 왕복이 1회다. 순차로 돌면 지연이 문장 수에 비례해
    # 늘어난다(실측: 왕복 3회에 9초). 문장끼리는 서로를 참조하지 않으므로
    # **동시에 물어도 결과가 달라지지 않는다.** 순서는 인덱스로 복원한다.
    judged = _judge_all(claims, ledger, judge, deadline)
    if judge is not None and deadline is not None and deadline():
        notes.append("시간이 부족해 LLM 교차검증(G5)은 생략했습니다.")

    for claim in claims:
        if claim.kind not in KINDS:
            verdicts.append(ClaimVerdict(claim, False, [GateOutcome("G0", False, "알 수 없는 kind")]))
            continue

        outcomes = [
            _g0_source(claim, ledger),
            _g1_citation(claim, ledger),
            _g2_entity(claim, ledger),
            _g3_number(claim, ledger),
            _g4_judgment(claim, ledger),
            _g6_absence(claim, ledger),
            _g7_actionable(claim, ledger),
        ]
        g8, replacement = _g8_disclosure(claim)
        outcomes.append(g8)
        if replacement:
            notes.append("일반 지식 문장에 출처 문구를 삽입했습니다.")

        if (
            equivalence is not None
            and claim.needs_llm_gate
            and claim.text
            and claim.text != claim.canonical_text
        ):
            ok = bool(equivalence(claim))
            outcomes.append(GateOutcome("G2b", ok, "" if ok else "표시 문장이 사실을 왜곡"))
        if id(claim) in judged:
            ok = judged[id(claim)]
            outcomes.append(GateOutcome("G5", ok, "" if ok else "근거만으로 참이라 볼 수 없음"))

        g4 = next(o for o in outcomes if o.gate == "G4")
        if not g4.passed:
            fatal = g4.detail

        kept = all(o.passed for o in outcomes)
        verdicts.append(ClaimVerdict(claim, kept, outcomes, replacement))

    grounded = [v for v in verdicts if v.claim.is_grounded_kind]
    dropped = [v for v in grounded if not v.kept]
    hr = (len(dropped) / len(grounded)) if grounded else 0.0

    if fatal:
        degraded = 3
        kept_claims: list[Claim] = []
        notes.append("판정 불변식 위반으로 생성 문장을 전부 폐기했습니다.")
    else:
        kept_claims = []
        for verdict in verdicts:
            if not verdict.kept:
                continue
            claim = verdict.claim
            if verdict.replaced_text:
                claim = Claim(
                    kind=claim.kind,
                    canonical_text=claim.canonical_text,
                    text=verdict.replaced_text,
                    evidence_ids=claim.evidence_ids,
                    absence_type=claim.absence_type,
                    bridged_to=claim.bridged_to,
                )
            kept_claims.append(claim)

        if grounded and hr >= 0.5:
            degraded = 2
            kept_claims = [c for c in kept_claims if not c.is_grounded_kind]
            notes.append("근거 미달 문장이 절반을 넘어 요약을 생략했습니다.")
        elif dropped:
            degraded = 1
        else:
            degraded = 0

    if not kept_claims and degraded < 2:
        degraded = max(degraded, 2)

    return VerifyResult(verdicts, kept_claims, hr, degraded, fatal, notes)


def downgrade_absence(claim: Claim) -> Claim:
    """G6 실패 시 ABSENCE_CONFIRMED → ABSENCE_UNKNOWN 문구로 낮춘다.

    "없습니다" 와 "찾지 못했습니다" 는 다른 말이다. 뭉치면 첫 번째의 가치
    (괜찮다는 확인은 보안 도구의 핵심 산출물)가 사라진다.
    """
    return Claim(
        kind="ABSENCE",
        canonical_text=claim.canonical_text.replace(
            "확인되지 않았습니다", "찾지 못했습니다"
        ).replace("없습니다", "찾지 못했습니다"),
        text=claim.display.replace("없었어요", "찾지 못했어요").replace(
            "없습니다", "찾지 못했습니다"
        ),
        evidence_ids=claim.evidence_ids,
        absence_type="UNKNOWN",
        bridged_to=claim.bridged_to,
    )
