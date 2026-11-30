"""ISMS-P 보고서 매핑 — 엔진 결과를 ISMS-P 통제항목 축으로 재구성."""
from .explanations import (
    apply_explanations,
    build_explanations,
    merge_explanations,
)
from .mapper import build_isms_p_report, load_mapping, map_control

__all__ = [
    "build_isms_p_report",
    "load_mapping",
    "map_control",
    "apply_explanations",
    "build_explanations",
    "merge_explanations",
]
