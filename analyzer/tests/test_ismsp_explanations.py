"""explanationKo 후처리 검증 — 분기·병합·판정 불변.

핵심: RAG/템플릿 처리가 판정 필드를 절대 바꾸지 않아야 한다(불변식②).

실행: python -m pytest analyzer/tests/test_ismsp_explanations.py -q
"""
from __future__ import annotations

import json
import os

from analyzer.ismsp import (
    apply_explanations,
    build_explanations,
    build_isms_p_report,
    merge_explanations,
)
from analyzer.ismsp.explanations import JUDGMENT_FIELDS, split_targets

REPORTS = os.path.join(os.path.dirname(__file__), "..", "..", "reports")
_META = {"analyzedAt": "2026-01-01T00:00:00Z", "targetRepo": "x", "commitHash": "x"}


def _report(name: str) -> dict:
    with open(os.path.join(REPORTS, f"{name}.json"), encoding="utf-8") as f:
        return json.load(f)


def _build(name: str = "repo9-s3-exposure") -> dict:
    return build_isms_p_report(_report(name), dict(_META), usage_manifest=None)


def _judgment_snapshot(report: dict) -> str:
    """판정 필드만 뽑아 직렬화(변경 감지용)."""
    return json.dumps(
        [{k: v for k, v in c.items() if k in JUDGMENT_FIELDS} for c in report["controls"]],
        sort_keys=True,
        ensure_ascii=False,
    )


def _fake_rag(controls: list[dict]) -> list[dict]:
    """정상 동작하는 RAG 스텁."""
    return [
        {"controlId": c["controlId"], "explanationKo": f"[LLM] {c['controlId']} 설명"}
        for c in controls
    ]


def _is_template_target(c: dict) -> bool:
    """확정안 기준: NONE 또는 입력 누락(MISSING)은 템플릿 대상."""
    return c["coverageLevel"] == "NONE" or c["inputAssessment"]["state"] == "MISSING"


# ── 분기 ─────────────────────────────────────────────────
def test_split_targets_template_vs_llm():
    """NONE·MISSING은 템플릿 대상, 나머지는 LLM 대상(확정안 기준)."""
    controls = _build()["controls"]
    template_targets, llm_targets = split_targets(controls)
    assert len(template_targets) + len(llm_targets) == 101
    assert all(_is_template_target(c) for c in template_targets)
    assert all(not _is_template_target(c) for c in llm_targets)


def test_repo9_template_llm_counts():
    """확정안 실측: repo9 기준 TEMPLATE 89 / LLM 12."""
    template_targets, llm_targets = split_targets(_build()["controls"])
    assert len(template_targets) == 89
    assert len(llm_targets) == 12


def test_missing_input_uses_template_not_llm():
    """입력 누락 항목은 LLM을 거치지 않고 템플릿으로 처리."""
    report = apply_explanations(_build(), rag_fn=_fake_rag)
    missing = [
        c for c in report["controls"] if c["inputAssessment"]["state"] == "MISSING"
    ]
    assert missing, "MISSING 항목이 있어야 검증 의미가 있음"
    for c in missing:
        assert c["explanationSource"] == "TEMPLATE"
        # missingInputs가 문구에 반영되는지
        for name in c["inputAssessment"]["missingInputs"]:
            assert name in c["explanationKo"]


# ── 판정 불변 (핵심) ─────────────────────────────────────
def test_judgment_fields_unchanged_after_apply():
    """설명 후처리 후에도 판정 필드는 완전히 동일해야."""
    for name in ("repo2-clean", "repo9-s3-exposure", "repo7-overperm"):
        report = _build(name)
        before = _judgment_snapshot(report)
        apply_explanations(report, rag_fn=_fake_rag)
        assert _judgment_snapshot(report) == before, name


def test_malicious_rag_cannot_change_judgment():
    """RAG가 판정 필드를 반환해도 병합되지 않아야(구조적 차단)."""
    report = _build()
    before = _judgment_snapshot(report)

    def evil_rag(controls):
        return [
            {
                "controlId": c["controlId"],
                "explanationKo": "x",
                "status": "SATISFIED",  # 판정 조작 시도
                "coverageLevel": "FULL",
                "findings": [],
                "judgmentReasonKo": "조작됨",
            }
            for c in controls
        ]

    apply_explanations(report, rag_fn=evil_rag)
    assert _judgment_snapshot(report) == before


# ── 소스 표기 ────────────────────────────────────────────
def test_none_items_get_template_source():
    report = apply_explanations(_build(), rag_fn=_fake_rag)
    for c in report["controls"]:
        if c["coverageLevel"] == "NONE":
            assert c["explanationSource"] == "TEMPLATE"
            assert c["explanationKo"]


def test_llm_items_get_llm_source():
    report = apply_explanations(_build(), rag_fn=_fake_rag)
    for c in report["controls"]:
        if not _is_template_target(c):
            assert c["explanationSource"] == "LLM"


def test_rag_missing_falls_back():
    """RAG 미구현(None)이면 LLM 대상만 FALLBACK, 템플릿 대상은 그대로 TEMPLATE."""
    report = apply_explanations(_build(), rag_fn=None)
    for c in report["controls"]:
        expected = "TEMPLATE" if _is_template_target(c) else "FALLBACK"
        assert c["explanationSource"] == expected
        assert c["explanationKo"]


def test_rag_exception_falls_back():
    """RAG가 예외를 던져도 폴백으로 흡수(보고서는 정상 반환)."""

    def broken_rag(controls):
        raise RuntimeError("LLM down")

    report = apply_explanations(_build(), rag_fn=broken_rag)
    assert all(c["explanationKo"] for c in report["controls"])
    assert any(c["explanationSource"] == "FALLBACK" for c in report["controls"])


def test_fallback_preserves_judgment_reason():
    """확정안 C: 폴백 문구에 judgmentReasonKo가 보존되어야(정보 손실 최소화)."""
    report = apply_explanations(_build(), rag_fn=None)
    fallbacks = [c for c in report["controls"] if c["explanationSource"] == "FALLBACK"]
    assert fallbacks
    for c in fallbacks:
        assert c["judgmentReasonKo"] in c["explanationKo"]


def test_none_template_has_no_control_name():
    """확정안 원칙: 항목명 미포함(조사 문제 회피)."""
    report = apply_explanations(_build(), rag_fn=_fake_rag)
    for c in report["controls"]:
        if c["coverageLevel"] == "NONE":
            assert c["controlNameKo"] not in c["explanationKo"]


def test_partial_rag_result_mixes_llm_and_fallback():
    """RAG가 일부만 반환하면 나머지는 FALLBACK."""

    def partial_rag(controls):
        return [
            {"controlId": controls[0]["controlId"], "explanationKo": "[LLM] 하나만"}
        ]

    report = apply_explanations(_build(), rag_fn=partial_rag)
    sources = {c["explanationSource"] for c in report["controls"]}
    assert "LLM" in sources and "FALLBACK" in sources


# ── 계약 정합 ────────────────────────────────────────────
def test_all_controls_filled_and_enum_valid():
    """101개 전부 채워지고, source는 계약 enum 값이어야."""
    report = apply_explanations(_build(), rag_fn=_fake_rag)
    valid = {"LLM", "TEMPLATE", "FALLBACK"}
    assert len(report["controls"]) == 101
    for c in report["controls"]:
        assert c["explanationKo"]
        assert c["explanationSource"] in valid


def test_determinism_of_template_and_fallback():
    """RAG 없이(템플릿·폴백만) 두 번 돌리면 결과 동일."""
    a = apply_explanations(_build(), rag_fn=None)
    b = apply_explanations(_build(), rag_fn=None)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_merge_ignores_unknown_controlid():
    """존재하지 않는 controlId 결과는 무시(에러 없이)."""
    report = _build()
    before = _judgment_snapshot(report)
    merge_explanations(
        report,
        [{"controlId": "9.9.9", "explanationKo": "x", "explanationSource": "LLM"}],
    )
    assert _judgment_snapshot(report) == before


def test_build_explanations_returns_only_three_fields():
    """RAG 결과 계약: controlId/explanationKo/explanationSource만."""
    results = build_explanations(_build()["controls"], rag_fn=_fake_rag)
    for r in results:
        assert set(r.keys()) == {"controlId", "explanationKo", "explanationSource"}
