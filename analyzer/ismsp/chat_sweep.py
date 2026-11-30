"""대화 전수 스윕 — **질문을 대량으로 만들고 불변식을 검사한다.**

왜 이것이 필요한가:

  지난 이틀간 채팅 결함을 여덟 번 고쳤는데 전부 같은 원인이었다.
  `detect_intents()` 가 못 알아듣는 표현이 오면 검색으로 새고, 검색은 낱말만
  겹치면 무엇이든 집어온다. 표본 47문항에서 **66%** 가 의도 미검출이었다.

  사용자가 쓸 말을 미리 다 적을 수는 없다. 그래서 접근을 바꾼다.

      예시 기반   "이 질문에 이렇게 답해야 한다"      (골든셋 62문항)
      속성 기반   "어떤 질문이 와도 이건 참이어야 한다"  (여기)

  질문은 **의도로부터 생성**한다. 그래서 정답 라벨이 공짜로 따라온다 —
  사람이 수천 건에 라벨을 붙일 필요가 없다. 이것이 대규모 검사를 가능하게
  하는 핵심 장치다.

사용:
    python -m analyzer.ismsp.chat_sweep                 # 기본(수백 건)
    python -m analyzer.ismsp.chat_sweep --full          # 전수(수천 건)
    python -m analyzer.ismsp.chat_sweep --report out.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from . import chat_generate as generate_mod
from .chat_agent import answer, detect_intents
from .chat_retrieve import build_retriever
from .chat_session import Session
from .chat_tools import ToolContext

# ─────────────────────────────────────────────────────────────
# 질문 생성
# ─────────────────────────────────────────────────────────────

#: 의도 → 그 의도를 요구하는 말투들. `{t}` 는 대상(항목명·규칙·주체)으로 치환된다.
#:
#: **한 의도에 말투를 여러 개 두는 것이 요점이다.** 정규식 하나가 막는 것은
#: 표현 하나뿐이므로, 같은 뜻을 다르게 말했을 때 뚫리는지를 봐야 한다.
INTENT_PHRASINGS: dict[str, tuple[str, ...]] = {
    "fix": (
        "어떻게 고쳐?", "어떻게 수정해?", "해결 방법 알려줘", "어떻게 조치해야 해?",
        "이거 어떻게 바꿔?", "완화하려면 어떻게 해?", "{t} 어떻게 고쳐?",
        "고치는 방법이 뭐야?", "어떤 식으로 손봐야 하나요?",
    ),
    "plan": (
        "조치 계획 알려줘", "뭐부터 고쳐야 해?", "수정 순서 알려줘",
        "어떤 순서로 조치해?", "우선순위 알려줘", "작업 순서 정해줘",
    ),
    "list": (
        "전부 나열해줘", "목록 줘", "하나씩 알려줘", "뭐뭐 있어?",
        "다 보여줘", "리스트로 보여줘", "항목 다 알려줘",
    ),
    "rank": (
        "가장 위험한 게 뭐야?", "제일 시급한 항목", "top 3 알려줘",
        "제일 심각한 거 뭐야?", "최우선 항목이 뭐죠?", "뭐가 제일 급해?",
    ),
    "why": (
        "왜 위험해?", "이거 왜 문제야?", "설명해줘", "{t} 왜 심각해?",
        "무슨 문제인지 설명해", "위험한 이유가 뭐야?",
    ),
    "confirm": (
        "이거 맞아?", "진짜 위반 맞아?", "{t} 라는 건가?",
        "그렇게 열려 있다는 건가요?", "이게 문제라는 거 맞죠?",
    ),
    "locate": (
        "어느 파일에 있어?", "몇 번째 줄이야?", "위치가 어디야?",
        "어디 파일에 있는 거야?", "소스 위치 알려줘",
    ),
    "aggregate": (
        "몇 건이야?", "총 몇 개야?", "요약해줘", "규칙별로 몇 건이야?",
        "심각도별로 정리해줘", "결론만 간단히", "판정 등급별로 나눠줘",
    ),
    "graph": (
        "권한 경로 보여줘", "차단 지점 어디야?", "누가 어디까지 갈 수 있어?",
        "경로 그래프 보여줘",
    ),
    "scope": (
        "뭘 봤고 뭘 안 봤어?", "분석 범위가 어떻게 돼?", "어디까지 검사한 거야?",
    ),
    "capability": (
        "뭘 할 수 있어?", "어떤 걸 물어보면 돼?", "못 하는 건 뭐야?",
    ),
    "unused": (
        "안 쓰는 권한 있어?", "미사용 권한 알려줘", "사용 안 하는 권한 뭐야?",
    ),
    "source_scope": (
        "무슨 문서를 보고 있어?", "어떤 자료를 참고해?",
    ),
    "explain_view": (
        "그래프 해석하는 방법", "저 그래프 어떻게 읽어?",
        "ISMS-P 보고서 어떻게 읽어?", "근거 카드 어떻게 보는거야?",
    ),
    "explain_term": (
        "CONFIRMED 가 무슨 뜻이야?", "chokepoint 가 뭐야?",
        "blastRadius 설명해줘", "removalPriority 가 뭐야?",
    ),
}

#: **사람이 실제로 쓸 법한 표현들.** 위 `INTENT_PHRASINGS` 는 우리가 쓴
#: 정규식과 어휘가 겹치므로 통과율이 실제보다 좋게 나온다. 이 묶음은 그
#: 편향을 깨려고 손으로 적었다 — 처음 측정에서 47문항 중 **66%** 가 의도
#: 미검출이었고, 그 숫자가 v6 설계의 출발점이다.
FIELD_SAMPLES: tuple[tuple[str, str], ...] = (
    ("rank", "뭐가 제일 급해?"),
    ("rank", "어디부터 손대면 좋을까?"),
    ("confirm", "developers가 iam에 와일드카드로 열려있어?"),
    ("confirm", "이 역할 위험한가?"),
    ("confirm", "admin_role 문제 있나요?"),
    ("confirm", "s3 쪽은 괜찮아?"),
    ("confirm", "ci_deployer 권한이 과한가?"),
    ("confirm", "이거 실제로 뚫릴 수 있어?"),
    ("confirm", "이 정책 최소권한 맞아?"),
    ("confirm", "이 결과 믿을 만해?"),
    ("confirm", "오탐 아니야?"),
    ("confirm", "인증 심사에서 문제될까?"),
    ("confirm", "이 역할 지워도 돼?"),
    ("why", "왜 이렇게 판단했어?"),
    ("why", "판정 근거가 뭐야?"),
    ("why", "어떤 규칙으로 걸린거야?"),
    ("why", "readonly는 왜 안 걸렸어?"),
    ("why", "공격자가 여기서 뭘 할 수 있어?"),
    ("aggregate", "지금 상태 어때?"),
    ("aggregate", "우리 인프라 안전해?"),
    ("aggregate", "점수로 치면 몇 점이야?"),
    ("aggregate", "보고서로 정리해줘"),
    ("aggregate", "요약 세 줄로"),
    ("aggregate", "한 문장으로 말하면?"),
    ("aggregate", "표로 정리해줘"),
    ("list", "critical 짜리만 보여줘"),
    ("locate", "iam.tf 어디 봐야 해?"),
    ("locate", "해당 라인 알려줘"),
    ("graph", "assume role 체인이 어떻게 돼?"),
    ("graph", "누가 admin 될 수 있어?"),
    ("fix", "권한 뭘 빼면 돼?"),
    ("fix", "이번 주에 뭐 고치면 돼?"),
    ("fix", "경영진한테 뭐라고 설명하지?"),
    ("unused", "미사용 권한 얼마나 돼?"),
    ("unused", "안 쓰는 거 정리하면 얼마나 줄어?"),
    ("capability", "이 도구 뭐 할 수 있어?"),
    ("capability", "어떻게 쓰는 거야?"),
    ("capability", "도움말"),
)

#: 말투 변형. 같은 뜻을 다르게 쓰는 실사용 형태를 흉내낸다.
STYLES: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("평문", lambda q: q),
    ("존댓말", lambda q: _polite(q)),
    ("줄임", lambda q: q.replace(" ", "") if len(q) < 14 else q),
    ("앞머리", lambda q: f"그럼 {q}"),
    ("뒷꼬리", lambda q: q.rstrip("?").rstrip(".") + " 좀 알려줘"),
    ("오타", lambda q: _typo(q)),
)

_POLITE = (
    ("알려줘", "알려주세요"), ("보여줘", "보여주세요"), ("해줘", "해주세요"),
    ("뭐야", "무엇인가요"), ("있어", "있나요"), ("돼", "되나요"),
    ("고쳐", "고치나요"), ("맞아", "맞나요"), ("어때", "어떤가요"),
)


def _polite(question: str) -> str:
    out = question
    for casual, formal in _POLITE:
        out = out.replace(casual, formal)
    return out


def _typo(question: str, *, rng: random.Random | None = None) -> str:
    """한 글자를 흘린다. 사용자는 오타를 낸다 — 그래도 답해야 한다."""
    rng = rng or random.Random(0)
    letters = [i for i, ch in enumerate(question) if "가" <= ch <= "힣"]
    if len(letters) < 3:
        return question
    cut = rng.choice(letters[1:-1])
    return question[:cut] + question[cut + 1:]


#: 절 연결 — 복합 질문을 만든다.
CONNECTORS = ("고 ", "며 ", ", ", " 그리고 ")


def _targets(analysis: dict[str, Any]) -> list[str]:
    """질문에 끼워 넣을 실제 대상 — 항목 제목·규칙·주체."""
    out: list[str] = []
    for finding in (analysis.get("findings") or [])[:8]:
        for key in ("title", "titleKo", "rule", "principal", "id"):
            value = finding.get(key)
            if isinstance(value, str) and value.strip():
                out.append(value.strip())
    return list(dict.fromkeys(out))[:12] or ["이 항목"]


def generate(
    analysis: dict[str, Any], *, full: bool = False, seed: int = 20260820
) -> list[dict[str, Any]]:
    """검사할 질문들. 각 항목은 기대 의도(라벨)를 달고 나온다.

    **라벨이 생성으로부터 나온다**는 점이 중요하다. 사람이 수천 건에 정답을
    붙이는 일 없이 "이 질문은 조치를 묻는다" 를 알 수 있다.
    """
    rng = random.Random(seed)
    targets = _targets(analysis)
    styles = STYLES if full else STYLES[:3]
    cases: list[dict[str, Any]] = []

    # ① 단일 의도 × 말투
    for intent, phrasings in INTENT_PHRASINGS.items():
        for phrasing in phrasings:
            base = phrasing.replace("{t}", rng.choice(targets))
            for name, transform in styles:
                text = transform(base).strip()
                if text:
                    cases.append({"q": text, "want": intent, "kind": f"단일/{name}"})

    # ①-b 실사용 표본 — 우리 어휘 밖의 표현
    for intent, text in FIELD_SAMPLES:
        cases.append({"q": text, "want": intent, "kind": "실사용"})

    # ② 복합 — 절 2~3개
    if full:
        pool = [
            (intent, phrasings[0].replace("{t}", rng.choice(targets)))
            for intent, phrasings in INTENT_PHRASINGS.items()
        ]
        for _ in range(240):
            picked = rng.sample(pool, rng.choice((2, 3)))
            joined = rng.choice(CONNECTORS).join(
                p[1].rstrip("?").rstrip(".") for p in picked
            )
            cases.append({
                "q": joined + "?",
                "want": picked[0][0],
                "parts": [p[0] for p in picked],
                "kind": "복합",
            })

    # ③ 후속 — 지시대명사
    follow = ("그거 어떻게 고쳐?", "그 위협에 대해 설명해", "그거 어디 있어?",
              "이 항목 왜 위험해?", "그 문제 몇 건이야?")
    for text in follow:
        cases.append({
            "q": text,
            "want": (detect_intents(text) or ("",))[0],
            "after": "가장 위험한 게 뭐야?",
            "kind": "후속",
        })

    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for case in cases:
        if case["q"] not in seen:
            seen.add(case["q"])
            unique.append(case)
    return unique


# ─────────────────────────────────────────────────────────────
# 불변식
# ─────────────────────────────────────────────────────────────

#: 의도별 "첫 문장이 이 종류의 답이다" 를 알아보는 표지.
#: 골든셋의 `lead` 와 같은 어휘를 쓴다 — 둘이 어긋나면 한쪽이 거짓말이 된다.
LEAD_MARKERS: dict[str, tuple[str, ...]] = {
    "fix": ("고치시면", "조치"),
    "plan": ("고칠 게", "순서"),
    "list": ("1.", "2."),
    "rank": ("제일 먼저 볼 건",),
    "why": ("이런 게 문제예요",),
    "confirm": ("확인해보니",),
    "locate": ("에 있어요", "안 담겨 있어요"),
    "aggregate": ("건", "문제", "규칙별로", "판정 등급별로"),
    "graph": ("권한 경로에",),
    "scope": ("모드로 봤고", "ISMS-P"),
    "capability": ("물어보실 수 있어요", "못 해요"),
    "unused": ("사용 이력", "안 쓰는 권한"),
    "source_scope": ("문서", "파일"),
    "explain_view": ("그래프", "리포트", "근거 카드", "미사용 권한"),
    "explain_term": ("CONFIRMED", "chokepoint", "blastRadius", "removalPriority",
                     "차단", "영향", "순서"),
}

#: 값이 빠진 자리. 사용자에게는 고장으로 보인다.
_HOLES = (
    re.compile(r"\s{2,}"),
    re.compile(r"볼 건\s*예요"),
    re.compile(r"항목은\s*입니다"),
    re.compile(r"위치는\s*입니다"),
)

#: ISMS-P 통제 번호가 첫 문장에 등장하는 형태.
_CONTROL_LEAD = re.compile(r"ISMS-P\s*\d\.\d")
#: 질문이 ISMS-P 를 실제로 언급했는가.
_ASKS_CONTROL = re.compile(r"(isms|인증기준|통제|\d\.\d)", re.IGNORECASE)


@dataclass
class Violation:
    code: str
    question: str
    detail: str


@dataclass
class SweepResult:
    total: int = 0
    elapsed_ms: float = 0.0
    violations: list[Violation] = field(default_factory=list)
    intent_missing: list[str] = field(default_factory=list)

    def by_code(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for v in self.violations:
            out[v.code] = out.get(v.code, 0) + 1
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "elapsedMs": round(self.elapsed_ms, 1),
            "violations": len(self.violations),
            "byCode": self.by_code(),
            "intentMissing": len(self.intent_missing),
            "intentMissRate": round(len(self.intent_missing) / max(self.total, 1), 4),
            "samples": [
                {"code": v.code, "q": v.question, "detail": v.detail}
                for v in self.violations[:40]
            ],
        }


def check(case: dict[str, Any], turn: dict[str, Any]) -> list[Violation]:
    """한 응답이 불변식을 지키는지. **기계가 판정할 수 있는 것만** 검사한다."""
    q = case["q"]
    out: list[Violation] = []
    claims = turn.get("claims") or []
    texts = [str(c.get("text") or "") for c in claims]
    lead = texts[0] if texts else ""

    # I-1 지어낸 문장이 없다
    if (turn.get("trust") or {}).get("hr", 0) != 0.0:
        out.append(Violation("I1-지어냄", q, f"hr={turn['trust']['hr']}"))

    # I-2 빈손 응답이 없다
    if not any(t.strip() for t in texts):
        out.append(Violation("I2-빈손", q, "문장 없음"))

    # I-3 첫 문장이 질문의 종류에 답한다
    want = case.get("want") or ""
    markers = LEAD_MARKERS.get(want)
    if markers and lead and not any(m in lead for m in markers):
        out.append(Violation("I3-딴답", q, f"기대 {markers} · 실제 {lead[:60]}"))

    # I-4 물어본 조각이 사라지지 않는다
    joined = "\n".join(texts)
    for part in case.get("parts") or []:
        part_markers = LEAD_MARKERS.get(part)
        if part_markers and not any(m in joined for m in part_markers):
            out.append(Violation("I4-조각증발", q, f"{part} 가 답에 없음"))

    # I-5 질문에 없는 대상을 1위로 소개하지 않는다
    if _CONTROL_LEAD.search(lead) and not _ASKS_CONTROL.search(q):
        out.append(Violation("I5-엉뚱한대상", q, lead[:60]))

    # I-6 부재 주장은 전수 근거로만 (게이트 G6 가 지키지만 이중으로 본다)
    for claim in claims:
        if claim.get("kind") == "ABSENCE" and not claim.get("evidenceIds"):
            out.append(Violation("I6-근거없는부재", q, str(claim.get("text"))[:60]))

    # I-8 근거 없는 사실 주장
    for claim in claims:
        if claim.get("kind") in ("FACT", "ABSENCE"):
            if not all(claim.get("evidenceIds") or []):
                out.append(Violation("I8-근거빔", q, str(claim.get("text"))[:60]))

    # I-9 값이 빠진 자리
    for claim in claims:
        for field_name in ("text", "canonicalText"):
            value = str(claim.get(field_name) or "")
            if any(hole.search(value) for hole in _HOLES):
                out.append(Violation("I9-빈칸", q, value[:60]))
                break

    return out


def run(
    analysis: dict[str, Any],
    *,
    full: bool = False,
    limit_ms: float = 4000.0,
    with_llm: bool = False,
    on_progress: Callable[[int, int], None] | None = None,
) -> SweepResult:
    """생성한 질문을 전부 돌리고 불변식 위반을 모은다.

    `with_llm` 이면 조사 계획 단계(v6 층 2)를 켠다. LLM 왕복이 붙어 훨씬
    느리므로 기본은 끔 — **결정론 경로만으로도 지켜야 할 불변식**을 먼저
    보는 것이 옳다. LLM 은 그 위에 얹는 것이지 바닥을 대신하지 않는다.
    """
    planner = generate_mod.build_planner() if with_llm else None
    if with_llm and planner is None:
        print("  [알림] LLM 미설정 — 결정론 경로만 측정합니다")
    ctx = ToolContext(analysis, build_retriever(analysis))
    cases = generate(analysis, full=full)
    result = SweepResult(total=len(cases))

    started = time.perf_counter()
    for index, case in enumerate(cases):
        session = Session()
        if case.get("after"):
            answer(case["after"], ctx, session=session)

        if not detect_intents(case["q"]):
            result.intent_missing.append(case["q"])

        began = time.perf_counter()
        try:
            turn = answer(case["q"], ctx, session=session, planner=planner)
        except Exception as error:                          # noqa: BLE001
            result.violations.append(
                Violation("I0-예외", case["q"], f"{type(error).__name__}: {error}")
            )
            continue
        took = (time.perf_counter() - began) * 1000

        result.violations.extend(check(case, turn))
        # I-10 응답 시간 상한
        if took > limit_ms:
            result.violations.append(
                Violation("I10-지연", case["q"], f"{took:.0f}ms")
            )
        if on_progress and index % 50 == 0:
            on_progress(index, len(cases))

    result.elapsed_ms = (time.perf_counter() - started) * 1000
    return result


def _load(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="대화 전수 스윕")
    parser.add_argument(
        "--report",
        default=os.path.join("reports", "repo10-iam-chain.json"),
        help="분석 결과 JSON(질문 생성의 재료)",
    )
    parser.add_argument("--full", action="store_true", help="전수(수천 건)")
    parser.add_argument("--llm", action="store_true",
                        help="조사 계획 단계를 켜고 측정(느림, API 키 필요)")
    parser.add_argument("--out", default="", help="결과 JSON 저장 경로")
    args = parser.parse_args(list(argv) if argv is not None else None)

    analysis = _load(args.report)
    print(f"분석: {args.report} · 모드: {'전수' if args.full else '기본'}")

    result = run(
        analysis,
        full=args.full,
        with_llm=args.llm,
        on_progress=lambda i, n: print(f"  {i}/{n} …", flush=True),
    )

    print()
    print(f"질문 {result.total}건 · {result.elapsed_ms / 1000:.1f}초")
    print(f"의도 미검출 {len(result.intent_missing)}건 "
          f"({len(result.intent_missing) / max(result.total, 1):.0%})")
    print(f"불변식 위반 {len(result.violations)}건")
    for code, count in sorted(result.by_code().items()):
        print(f"    {code:20} {count}")

    if result.violations:
        print()
        print("표본:")
        for violation in result.violations[:12]:
            print(f"  [{violation.code}] {violation.question}")
            print(f"      {violation.detail}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result.as_dict(), handle, ensure_ascii=False, indent=2)
        print(f"\n저장: {args.out}")

    return 0 if not result.violations else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
