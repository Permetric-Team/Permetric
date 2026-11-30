"""실제 ISMS-P 샘플 JSON을 이용한 RAG 품질 평가 실행 도구.

실행 예:
    python -m analyzer.ismsp.run_rag_evaluation `
        ".\샘플출력_repo9-s3-exposure.json"

출력:
    rag_evaluation_results.json
    rag_evaluation_results.csv
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from .rag import generate_explanations
from .rag_evaluation import (
    evaluate_explanations,
    evaluation_results_to_dicts,
)


DEFAULT_JSON_OUTPUT = "rag_evaluation_results.json"
DEFAULT_CSV_OUTPUT = "rag_evaluation_results.csv"


def load_controls(input_path: Path) -> list[dict[str, Any]]:
    """ISMS-P 보고서 JSON에서 controls 목록을 읽는다."""

    with input_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        report = json.load(file)

    controls = report.get("controls")

    if not isinstance(controls, list):
        raise ValueError(
            "입력 JSON에 controls 배열이 없습니다."
        )

    return controls


def select_generated_controls(
    controls: list[dict[str, Any]],
    explanations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """RAG가 실제 설명을 반환한 항목만 평가 대상으로 선택한다.

    NONE·MISSING 등 서버 템플릿 또는 FALLBACK 처리 대상은
    이 실행 파일에서 직접 평가하지 않는다.
    """

    generated_control_ids = {
        item.get("controlId")
        for item in explanations
        if item.get("controlId")
    }

    return [
        control
        for control in controls
        if control.get("controlId")
        in generated_control_ids
    ]


def write_json(
    output_path: Path,
    rows: list[dict[str, Any]],
) -> None:
    """평가 결과를 JSON 파일로 저장한다."""

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            rows,
            file,
            ensure_ascii=False,
            indent=2,
        )


def write_csv(
    output_path: Path,
    rows: list[dict[str, Any]],
) -> None:
    """평가 결과를 CSV 파일로 저장한다."""

    if not rows:
        output_path.write_text(
            "",
            encoding="utf-8-sig",
        )
        return

    fieldnames = [
        "control_id",
        "coverage_level",
        "status",
        "explanation_ko",
        "validation_passed",
        "validation_violations",
        "hallucination",
        "factual_consistency",
        "groundedness",
        "completeness",
        "conciseness",
        "style_consistency",
        "actionability",
        "review_comment",
    ]

    with output_path.open(
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )
        writer.writeheader()

        for row in rows:
            csv_row = dict(row)

            # CSV에서는 오류 코드 목록을 보기 쉽게 문자열로 변환
            csv_row["validation_violations"] = ", ".join(
                row.get("validation_violations") or []
            )

            writer.writerow(csv_row)


def print_summary(
    controls_count: int,
    generated_count: int,
    rows: list[dict[str, Any]],
) -> None:
    """PowerShell에 평가 결과 요약을 출력한다."""

    passed_count = sum(
        1
        for row in rows
        if row.get("validation_passed") is True
    )

    failed_count = len(rows) - passed_count

    hallucination_count = sum(
        1
        for row in rows
        if row.get("hallucination") is True
    )

    print()
    print("=== RAG 품질 평가 결과 ===")
    print(f"전체 입력 통제항목: {controls_count}개")
    print(f"RAG 설명 생성 항목: {generated_count}개")
    print(f"검증 통과: {passed_count}개")
    print(f"검증 실패: {failed_count}개")
    print(f"환각 의심: {hallucination_count}개")


def parse_args() -> argparse.Namespace:
    """PowerShell 명령행 인자를 읽는다."""

    parser = argparse.ArgumentParser(
        description=(
            "ISMS-P 샘플 JSON을 이용해 "
            "RAG 설명 생성 및 품질 평가를 수행합니다."
        )
    )

    parser.add_argument(
        "input_json",
        type=Path,
        help="ISMS-P 보고서 JSON 파일 경로",
    )

    parser.add_argument(
        "--json-output",
        type=Path,
        default=Path(DEFAULT_JSON_OUTPUT),
        help="JSON 평가 결과 저장 경로",
    )

    parser.add_argument(
        "--csv-output",
        type=Path,
        default=Path(DEFAULT_CSV_OUTPUT),
        help="CSV 평가 결과 저장 경로",
    )

    return parser.parse_args()


def main() -> None:
    """샘플 데이터 기반 RAG 평가를 실행한다."""

    args = parse_args()

    if not args.input_json.exists():
        raise FileNotFoundError(
            f"입력 파일을 찾을 수 없습니다: "
            f"{args.input_json}"
        )

    controls = load_controls(args.input_json)

    # 현재 rag.py를 이용해 explanationKo 생성
    explanations = generate_explanations(controls)

    # RAG가 실제 설명을 반환한 항목만 평가
    evaluation_controls = select_generated_controls(
        controls,
        explanations,
    )

    results = evaluate_explanations(
        evaluation_controls,
        explanations,
    )

    rows = evaluation_results_to_dicts(results)

    write_json(
        args.json_output,
        rows,
    )

    write_csv(
        args.csv_output,
        rows,
    )

    print_summary(
        controls_count=len(controls),
        generated_count=len(explanations),
        rows=rows,
    )

    print(
        f"JSON 결과: {args.json_output.resolve()}"
    )
    print(
        f"CSV 결과: {args.csv_output.resolve()}"
    )


if __name__ == "__main__":
    main()