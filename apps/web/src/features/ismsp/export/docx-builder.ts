/**
 * DOCX export builder.
 *
 * `docx` is loaded with `await import()` *inside* buildDocxBlob, not at
 * module top-level (같은 이유로 xlsx-builder.ts와 동일 패턴 — 초기 번들 보호).
 *
 * Structure intentionally mirrors `ui/ismsp-audit-report.tsx` (the existing
 * A4 print/preview component) section-by-section: cover → 진단 정보 →
 * 1.진단 종합 요약 → 자동 분석 범위 안내 → 2.조치 필요 항목(조건부) →
 * 3.전체 통제항목 결과 → 효력 범위 안내. That component is explicitly
 * off-limits to edit (handoff doc), so its wording is duplicated here rather
 * than shared via import — if you change one, check the other so content
 * doesn't drift into two versions.
 *
 * Counts/labels/sorting come from `ismsp-model.ts`, the same single source
 * the screen and the PDF path already use.
 */
import type { IsmsPControlResult, IsmsPReport } from '../api/types';
// 타입 전용 import — 컴파일 시 소거되어 런타임 번들에 영향 없음(위 dynamic import 의도 유지).
import type { IBordersOptions, IIndentAttributesProperties } from 'docx';
import {
  COVERAGE_LABEL,
  compareControlId,
  countAutoAnalyzed,
  countByCategory,
  isAutoAnalyzed,
  matchesCategory,
  remediationFallbackText,
  reportStatusLabel,
  summarizeRationale,
} from '../ismsp-model';

/* ── ismsp-audit-report.tsx와 동일 문구(듀얼 소스, 위 주석 참고) ────── */

const REPORT_EYEBROW = 'INTERNAL · 보안 분석 보고서';
const REPORT_TITLE = 'ISMS-P IaC 보안 점검 종합 보고서';
const REPORT_SUBTITLE = '인프라 코드(IaC) 정적 분석 기반 자동 진단 결과';
const DIAGNOSIS_METHOD = 'IaC 정적 분석 (자동)';

const SCOPE_NOTICE_TITLE = '자동 분석 범위 안내';
const SCOPE_NOTICE_BODY =
  '본 보고서는 IaC 코드 분석으로 자동 판정 가능한 ISMS-P 통제항목을 대상으로 생성되었습니다. ' +
  '정책·운영 절차·담당자 확인 등이 필요한 통제는 자동 분석 대상에 포함되지 않으며, 별도의 수동 점검이 ' +
  '필요합니다. 개선 권고는 자동 분석으로 확정 가능한 항목에 한하여 제공됩니다.';

/* remediationKo 없음 안내 문구는 ismsp-model.ts의 remediationFallbackText()로 분기
   (coverageLevel/status에 따라 "범위 밖" vs "위반 확인" 문구가 갈린다). */

const LEGAL_NOTICE_TITLE = '보고서 효력 및 법적 고지';
const LEGAL_NOTICE_BODY =
  '본 보고서는 인프라 형상 코드(IaC) 정적 검증 결과를 바탕으로 생성되었으며, 실제 클라우드 런타임 ' +
  '환경의 운영 상태 및 서면 절차 수행 여부에 따라 최종 KISA 공식 ISMS-P 심사 결과와는 차이가 있을 수 ' +
  '있습니다. 판정은 엔진 룰 기반의 결정론적 분석으로, 동일 커밋에 대해 동일한 결과를 보장합니다.';

const MANUAL_NOTICE_TITLE = '수동 점검 대상 안내';
const MANUAL_NOTICE_BODY =
  '본 보고서는 전체 통제항목 중 자동 분석이 가능한 항목을 대상으로 합니다. 자동 분석 범위를 벗어나는 ' +
  '통제항목은 정책, 운영 절차 및 관련 문서 등 추가 증적을 기반으로 담당자의 수동 검토가 필요합니다. ' +
  '세부 담당자 확인 항목 및 필요 증적은 상세 패널과 XLSX·CSV·JSON 내보내기 파일에서 확인할 수 있습니다.';

/** ismsp-audit-report.tsx의 formatDate와 동일 규칙('YYYY. M. D.', 시각 없음). */
function formatReportDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}. ${d.getMonth() + 1}. ${d.getDate()}.`;
}

/** 판정 라벨별 강조 스타일 — 화면 배지 색 언어를 문서에도 그대로 옮긴다.
 *  bg는 뱃지 필(pill) 배경색(run shading)으로, color는 그 위 텍스트 색으로 쓰인다. */
const STATUS_STYLE: Record<string, { color: string; bg: string; bold: boolean }> = {
  '조치 필요': { color: 'B45309', bg: 'FEF3C7', bold: true }, // amber + 굵게
  '충족': { color: '15803D', bg: 'DCFCE7', bold: true }, // 초록 + 굵게
  '증적 부족': { color: '64748B', bg: 'F1F5F9', bold: false }, // 차분한 청회색 + 보통 굵기
  '검토 필요': { color: '64748B', bg: 'F1F5F9', bold: false }, // 위와 동일 계열(둘 다 STATUS_LABEL 폴백)
  '참고 신호': { color: '94A3B8', bg: 'F8FAFC', bold: false }, // 참고 성격 상태 — 회색 + 보통 굵기
};
const STATUS_STYLE_FALLBACK = { color: '94A3B8', bg: 'F8FAFC', bold: false };

/** 심각도별 강조 색상 — critical/high 외엔 중립 톤. bg는 뱃지 필 배경색. */
const SEVERITY_COLOR: Record<string, { text: string; bg: string }> = {
  critical: { text: 'B91C1C', bg: 'FEE2E2' },
  high: { text: 'C2410C', bg: 'FFEDD5' },
};
const SEVERITY_COLOR_FALLBACK = { text: '475569', bg: 'F1F5F9' };

function sortedControls(controls: readonly IsmsPControlResult[]): IsmsPControlResult[] {
  return controls.slice().sort((a, b) => compareControlId(a.controlId, b.controlId));
}

/** Builds the ISMS-P audit report as a .docx Blob. */
export async function buildDocxBlob(report: IsmsPReport): Promise<Blob> {
  const docx = await import('docx');
  const {
    Document,
    Packer,
    Paragraph,
    TextRun,
    HeadingLevel,
    AlignmentType,
    Table,
    TableRow,
    TableCell,
    WidthType,
    BorderStyle,
    ShadingType,
  } = docx;

  const controls = sortedControls(report.controls);
  const counts = countByCategory(controls);
  const autoCount = countAutoAnalyzed(controls);
  const manualCount = controls.length - autoCount;
  const satisfiedCount = controls.filter((c) => c.status === 'SATISFIED').length;
  const actionItems = controls.filter((c) => matchesCategory(c, 'ACTION_REQUIRED'));
  const autoItems = controls.filter(isAutoAnalyzed);
  const analyzedAt = formatReportDate(report.metadata.analyzedAt);

  /**
   * `TextRun` 생성 헬퍼 — `noProof: true`를 기본으로 강제한다.
   *
   * Word의 "편집기(Editor)" 맞춤법/문장 다듬기 제안이 라벨·항목명 일부 단어에만
   * 파란 밑줄을 그려 넣어(예: "위험 요약"에서 "요약"만) 실제 서식처럼 보이는
   * 문제가 있었다 — 문서 내용과 무관하게 Word가 열람 시점에 덧그리는 표시라
   * 우리 색상·스타일을 바꿔도 사라지지 않는다. `noProof`(OOXML `w:noProof`)는
   * 해당 run을 맞춤법/문법 검사 대상에서 제외해 이 표시 자체가 뜨지 않게 한다.
   */
  function run(options: ConstructorParameters<typeof TextRun>[0] & object) {
    return new TextRun({ noProof: true, ...options });
  }

  /** run 배경색을 필(pill)처럼 보이게 하는 shading 헬퍼 — 둥근 모서리는 OOXML에 없어 재현 불가.
   *  ShadingType이 동적 import 스코프 안에 있어 이 헬퍼도 buildDocxBlob 내부에 둔다. */
  function pillShading(fill: string) {
    return { type: ShadingType.CLEAR, fill, color: 'auto' };
  }

  const thinBorder = {
    top: { style: BorderStyle.SINGLE, size: 2, color: 'CBD5E1' },
    bottom: { style: BorderStyle.SINGLE, size: 2, color: 'CBD5E1' },
    left: { style: BorderStyle.SINGLE, size: 2, color: 'CBD5E1' },
    right: { style: BorderStyle.SINGLE, size: 2, color: 'CBD5E1' },
  };

  function metaCell(label: string, value: string) {
    return new TableCell({
      borders: thinBorder,
      margins: { top: 100, bottom: 100, left: 150, right: 150 },
      children: [
        new Paragraph({ children: [run({ text: label, size: 16, color: '94A3B8' })] }),
        new Paragraph({ children: [run({ text: value, size: 22, bold: true })] }),
      ],
    });
  }

  /** KPI 요약 칸 전용 — 카드처럼 보이도록 배경색을 채우고 숫자를 크게 강조한다. */
  function kpiCell(label: string, value: string, opts?: { fill?: string; valueColor?: string }) {
    return new TableCell({
      borders: thinBorder,
      shading: opts?.fill ? { fill: opts.fill, color: 'auto', type: ShadingType.CLEAR } : undefined,
      margins: { top: 150, bottom: 150, left: 150, right: 150 },
      children: [
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [run({ text: value, size: 32, bold: true, color: opts?.valueColor })],
        }),
        new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [run({ text: label, size: 16, color: '64748B' })],
        }),
      ],
    });
  }

  const metaTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({
        children: [
          metaCell('진단 대상', report.metadata.targetRepo),
          metaCell('Commit', report.metadata.commitHash.slice(0, 7)),
        ],
      }),
      new TableRow({
        children: [metaCell('진단 일시', analyzedAt), metaCell('진단 방식', DIAGNOSIS_METHOD)],
      }),
    ],
  });

  function sectionHeading(numbered: string) {
    return new Paragraph({
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 400, after: 150 },
      children: [run({ text: numbered, bold: true })],
    });
  }

  function bodyParagraph(
    text: string,
    opts?: {
      italic?: boolean;
      color?: string;
      border?: IBordersOptions;
      indent?: IIndentAttributesProperties;
    },
  ) {
    return new Paragraph({
      spacing: { after: opts?.border ? 200 : 100 },
      border: opts?.border,
      indent: opts?.indent,
      children: [run({ text, size: 20, italics: opts?.italic, color: opts?.color })],
    });
  }

  /** 제목은 검정(기본색), 본문만 회색으로 — bodyColor를 넘기면 본문 색을 덮어쓴다. */
  function noticeBlock(title: string, body: string, opts?: { bodyColor?: string }) {
    return [
      new Paragraph({
        spacing: { before: 200 },
        children: [run({ text: title, bold: true, size: 18, color: '000000' })],
      }),
      bodyParagraph(body, { color: opts?.bodyColor }),
    ];
  }

  // 1. 진단 종합 요약
  const summaryParagraph = new Paragraph({
    spacing: { after: 150 },
    children: [
      run({
        text:
          `전체 ${controls.length}개 통제항목 중 자동 분석 대상인 ${autoCount}개를 기준으로 진단을 ` +
          `수행한 결과, ${satisfiedCount}개 충족, ${counts.ACTION_REQUIRED}개 조치 필요가 확인되었습니다.`,
        size: 20,
      }),
    ],
  });

  const statTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({
        children: [
          kpiCell('자동 분석 대상', String(autoCount)),
          kpiCell('충족', String(satisfiedCount), { fill: 'F0FDF4', valueColor: '15803D' }),
          kpiCell('조치 필요', String(counts.ACTION_REQUIRED), { fill: 'FFFBEB', valueColor: 'B45309' }),
          kpiCell('자동 분석 제외', String(manualCount)),
        ],
      }),
    ],
  });

  // 2. 조치 필요 항목 (조건부 — actionItems가 있을 때만, ismsp-audit-report.tsx와 동일)
  const actionSection =
    actionItems.length > 0
      ? [
          sectionHeading(`2. 조치 필요 항목 (${actionItems.length}건)`),
          ...actionItems.flatMap((c) => {
            const primary = c.findings[0];
            const severityKey = primary?.severity.toLowerCase();
            const severityStyle = (severityKey && SEVERITY_COLOR[severityKey]) || SEVERITY_COLOR_FALLBACK;
            const lines = [
              new Paragraph({
                spacing: { before: 200 },
                children: [
                  run({ text: `${c.controlId}  `, font: 'Consolas', size: 18, color: '64748B' }),
                  run({ text: c.controlNameKo, bold: true, size: 20 }),
                  ...(primary
                    ? [
                        run({ text: '  ' }),
                        run({
                          text: `${primary.severity.toUpperCase()}`,
                          size: 16,
                          bold: true,
                          color: severityStyle.text,
                          shading: pillShading(severityStyle.bg),
                        }),
                      ]
                    : []),
                ],
              }),
            ];
            if (primary) {
              lines.push(
                new Paragraph({
                  children: [
                    run({ text: '위험 요약  ', size: 18, color: '94A3B8' }),
                    run({ text: primary.titleKo, size: 18 }),
                  ],
                }),
              );
            }
            lines.push(
              c.remediationKo
                ? new Paragraph({
                    spacing: { after: 200 },
                    children: [
                      run({ text: '개선 권고  ', size: 18, color: '94A3B8' }),
                      run({ text: c.remediationKo, size: 18 }),
                    ],
                  })
                : bodyParagraph(remediationFallbackText(c), { italic: true }),
            );
            return lines;
          }),
        ]
      : [
          sectionHeading('2. 조치 필요 항목 (0건)'),
          bodyParagraph('자동 분석 결과, 현재 조치가 필요한 항목은 확인되지 않았습니다.', {
            color: '64748B',
          }),
        ];

  // 3. 전체 통제항목 결과 — 표 (autoItems만, NONE 제외 — ismsp-audit-report.tsx와 동일 범위)
  // 컬럼 너비: 판정/분석 범위는 '증적 부족'·'완전 자동'·'부분 자동'·'참고 증적'이 한 줄에
  // 들어갈 정도로만 확보하고, 근거 요약이 남는 공간을 전부 가져간다.
  const RESULT_COLUMN_WIDTH = { controlId: 10, status: 13, coverage: 13, rationale: 64 };
  const ZEBRA_FILL = 'F8FAFC';

  function headerCell(text: string, widthPercent: number) {
    return new TableCell({
      borders: thinBorder,
      shading: { fill: 'F1F5F9' },
      width: { size: widthPercent, type: WidthType.PERCENTAGE },
      margins: { top: 60, bottom: 60, left: 100, right: 100 },
      children: [new Paragraph({ children: [run({ text, bold: true, size: 16 })] })],
    });
  }
  function bodyCell(
    text: string,
    widthPercent: number,
    opts?: { zebra?: boolean; color?: string; bold?: boolean },
  ) {
    return new TableCell({
      borders: thinBorder,
      width: { size: widthPercent, type: WidthType.PERCENTAGE },
      shading: opts?.zebra ? { fill: ZEBRA_FILL } : undefined,
      margins: { top: 60, bottom: 60, left: 100, right: 100 },
      children: [
        new Paragraph({
          children: [run({ text, size: 16, color: opts?.color, bold: opts?.bold })],
        }),
      ],
    });
  }

  const resultsTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({
        children: [
          headerCell('통제항목', RESULT_COLUMN_WIDTH.controlId),
          headerCell('판정', RESULT_COLUMN_WIDTH.status),
          headerCell('분석 범위', RESULT_COLUMN_WIDTH.coverage),
          headerCell('근거 요약', RESULT_COLUMN_WIDTH.rationale),
        ],
      }),
      ...autoItems.map((c, index) => {
        const zebra = index % 2 === 1;
        const statusLabel = reportStatusLabel(c);
        const statusStyle = STATUS_STYLE[statusLabel] ?? STATUS_STYLE_FALLBACK;
        return new TableRow({
          children: [
            bodyCell(c.controlId, RESULT_COLUMN_WIDTH.controlId, { zebra }),
            bodyCell(statusLabel, RESULT_COLUMN_WIDTH.status, {
              zebra,
              bold: statusStyle.bold,
              color: statusStyle.color,
            }),
            bodyCell(COVERAGE_LABEL[c.coverageLevel], RESULT_COLUMN_WIDTH.coverage, { zebra }),
            bodyCell(summarizeRationale(c), RESULT_COLUMN_WIDTH.rationale, { zebra }),
          ],
        });
      }),
    ],
  });

  const doc = new Document({
    sections: [
      {
        children: [
          new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 80 },
            children: [run({ text: REPORT_EYEBROW, size: 16, color: '94A3B8' })],
          }),
          new Paragraph({
            alignment: AlignmentType.CENTER,
            heading: HeadingLevel.TITLE,
            spacing: { after: 80 },
            children: [run({ text: REPORT_TITLE, bold: true })],
          }),
          new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 300 },
            border: { bottom: { style: BorderStyle.SINGLE, size: 12, color: '0F172A' } },
            children: [run({ text: REPORT_SUBTITLE, size: 18, color: '64748B' })],
          }),

          metaTable,

          sectionHeading('1. 진단 종합 요약'),
          summaryParagraph,
          statTable,
          ...noticeBlock(SCOPE_NOTICE_TITLE, SCOPE_NOTICE_BODY, { bodyColor: '64748B' }),

          ...actionSection,

          sectionHeading(`3. 전체 통제항목 결과 (자동 분석 ${autoCount}개)`),
          resultsTable,

          ...noticeBlock(LEGAL_NOTICE_TITLE, LEGAL_NOTICE_BODY, { bodyColor: '64748B' }),
          ...noticeBlock(MANUAL_NOTICE_TITLE, MANUAL_NOTICE_BODY, { bodyColor: '64748B' }),
        ],
      },
    ],
  });

  return Packer.toBlob(doc);
}
