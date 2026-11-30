/**
 * PDF export builder — pdf-lib 기반, 클라이언트에서 직접 Blob 생성.
 *
 * `pdf-lib`/`@pdf-lib/fontkit`는 buildPdfBlob 내부에서 동적 import 한다
 * (docx-builder.ts / xlsx-builder.ts와 동일 패턴 — 초기 번들 보호).
 *
 * docx-builder.ts와 섹션 구성을 대칭으로 맞춘다: 표지 → 진단 정보 →
 * 1.진단 종합 요약(KPI) → 자동 분석 범위 안내 → 2.조치 필요 항목(조건부) →
 * 3.전체 통제항목 결과 → 효력 범위 안내. 문구/색상/카운트도 동일 소스
 * (ismsp-model.ts, docx-builder.ts의 STATUS_STYLE/SEVERITY_COLOR 팔레트)를
 * 그대로 재사용한다 — 화면·DOCX·PDF 세 출력물의 표현이 갈라지지 않게.
 *
 * pdf-lib에는 Word 같은 자동 줄바꿈/페이지 넘김이 없어서, 그 역할을 아래
 * PdfCursor가 대신한다: 텍스트 폭을 직접 재서 줄바꿈하고, 페이지 바닥에
 * 가까워지면 새 페이지를 만들고, 표는 헤더 행을 새 페이지마다 다시 그린다.
 *
 * 한글 폰트: pdf-lib 내장 표준 14 폰트는 한글을 지원하지 않으므로
 * fontkit으로 TTF를 직접 임베드한다. 폰트 바이트는 public/fonts/의
 * Pretendard Regular/Bold(공식 OFL 배포본 v1.3.9, SIL Open Font License 1.1 —
 * public/fonts/LICENSE-Pretendard.txt에 라이선스 전문 포함) TTF를 fetch로 읽어
 * loadKoreanFonts()에서 embedFont(subset:false)한다. fontkit은 Pretendard의
 * OTF(CFF)를 임베드하지 못하므로 반드시 TTF(glyf)를 써야 한다. 통제항목
 * 코드/Commit처럼 고정폭이 필요한 값은 pdf-lib 표준 14 폰트인 Courier를
 * 쓴다(ASCII만 쓰는 값이라 한글 임베딩과 무관).
 */
import type { IsmsPControlResult, IsmsPReport } from '../api/types';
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

/* ── docx-builder.ts와 동일 문구/팔레트(듀얼 소스) ──────────────────
 * docx-builder.ts 상단 주석과 동일한 이유로 여기서도 복제한다: 두 빌더는
 * 서로 값을 import하지 않는 별개 출력 파이프라인이고(초기 번들 보호를 위해
 * 둘 다 동적 import 스코프 안에서 동작), ismsp-audit-report.tsx는 수정
 * 금지 대상이라 문구의 단일 소스로 삼을 수 없다. 문구/색을 바꿀 땐 세
 * 파일(화면·docx·pdf)을 함께 확인할 것. */

const REPORT_EYEBROW = 'INTERNAL · 보안 분석 보고서';
const REPORT_TITLE = 'ISMS-P IaC 보안 점검 종합 보고서';
const REPORT_SUBTITLE = '인프라 코드(IaC) 정적 분석 기반 자동 진단 결과';
const DIAGNOSIS_METHOD = 'IaC 정적 분석 (자동)';

const SCOPE_NOTICE_TITLE = '자동 분석 범위 안내';
const SCOPE_NOTICE_BODY =
  '본 보고서는 IaC 코드 분석으로 자동 판정 가능한 ISMS-P 통제항목을 대상으로 생성되었습니다. ' +
  '정책·운영 절차·담당자 확인 등이 필요한 통제는 자동 분석 대상에 포함되지 않으며, 별도의 수동 점검이 ' +
  '필요합니다. 개선 권고는 자동 분석으로 확정 가능한 항목에 한하여 제공됩니다.';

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

/** ismsp-audit-report.tsx / docx-builder.ts의 formatDate와 동일 규칙('YYYY. M. D.'). */
function formatReportDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}. ${d.getMonth() + 1}. ${d.getDate()}.`;
}

/** docx-builder.ts STATUS_STYLE과 동일 hex(뱃지 배경/글자색 팔레트 — rgb 변환은 PdfCursor.color가 담당). */
const STATUS_STYLE: Record<string, { color: string; bg: string; bold: boolean }> = {
  '조치 필요': { color: 'B45309', bg: 'FEF3C7', bold: true },
  '충족': { color: '15803D', bg: 'DCFCE7', bold: true },
  '증적 부족': { color: '64748B', bg: 'F1F5F9', bold: false },
  '검토 필요': { color: '64748B', bg: 'F1F5F9', bold: false },
  '참고 신호': { color: '94A3B8', bg: 'F8FAFC', bold: false },
};
const STATUS_STYLE_FALLBACK = { color: '94A3B8', bg: 'F8FAFC', bold: false };

/** docx-builder.ts SEVERITY_COLOR와 동일 hex. */
const SEVERITY_COLOR: Record<string, { text: string; bg: string }> = {
  critical: { text: 'B91C1C', bg: 'FEE2E2' },
  high: { text: 'C2410C', bg: 'FFEDD5' },
};
const SEVERITY_COLOR_FALLBACK = { text: '475569', bg: 'F1F5F9' };

/** controlId 오름차순 정렬(화면·docx-builder.ts와 동일 규칙). */
function sortedControls(controls: readonly IsmsPControlResult[]): IsmsPControlResult[] {
  return controls.slice().sort((a, b) => compareControlId(a.controlId, b.controlId));
}

/* ────────────────────────────────────────────────────────────────
 * 레이아웃 상수 — docx-builder.ts의 RESULT_COLUMN_WIDTH 등과 마찬가지로
 * 여기서 한 곳에 모아둔다. 단위는 pt (72pt = 1inch), A4 = 595.28 x 841.89pt.
 * ──────────────────────────────────────────────────────────────── */

const PAGE = {
  width: 595.28,
  height: 841.89,
  marginTop: 56, // ismsp-audit-report.tsx @page margin(14mm)과 근사
  marginBottom: 56,
  marginLeft: 48, // 12mm 근사
  marginRight: 48,
} as const;

const CONTENT_WIDTH = PAGE.width - PAGE.marginLeft - PAGE.marginRight;

const FONT_SIZE = {
  title: 22,
  h1: 15,
  body: 10,
  small: 8,
  kpiValue: 17,
} as const;

const LINE_HEIGHT_RATIO = 1.4;

const NOTICE_BODY_SIZE = FONT_SIZE.small + 1.5;
const ACTION_ITEM_BODY_SIZE = FONT_SIZE.small + 1.5;
const ACTION_ITEM_TITLE_SIZE = FONT_SIZE.body + 0.5;
const ACTION_ITEM_ID_SIZE = FONT_SIZE.small + 0.5;


/** 카드류(진단 정보/KPI/안내 박스/조치 카드) 공통 모서리 반경 — 기준 PDF의
 *  둥근 카드 느낌을 재현. 뱃지/pill은 각자 자기 높이의 절반을 반경으로 쓴다. */
const CARD_RADIUS = 8;

/* ────────────────────────────────────────────────────────────────
 * 한글 폰트 로딩 — regular/bold는 fontkit으로 임베드한 Pretendard(공식 OFL
 * 배포본, SIL OFL 1.1), mono는 fontkit 없이 쓸 수 있는 pdf-lib 표준
 * 폰트(Courier) — 통제항목 코드/Commit 해시처럼 ASCII 고정폭 값 전용
 * (기준 PDF와 동일하게 이 두 값만 모노스페이스로 그린다. 한글이 섞인 값은
 * mono로 보내지 않을 것).
 * ──────────────────────────────────────────────────────────────── */

interface KoreanFontSet {
  regular: import('pdf-lib').PDFFont;
  bold: import('pdf-lib').PDFFont;
  mono: import('pdf-lib').PDFFont;
}

async function loadKoreanFonts(
  pdfDoc: import('pdf-lib').PDFDocument,
): Promise<KoreanFontSet> {
  const { StandardFonts } = await import('pdf-lib');
  const fontkit = (await import('@pdf-lib/fontkit')).default;
  pdfDoc.registerFontkit(fontkit);

  // Pretendard 공식 OFL 배포본(Regular/Bold, static TTF, v1.3.9)을
  // public/fonts/에서 fetch로 읽는다. 라이선스 고지는
  // public/fonts/LICENSE-Pretendard.txt에 전문을 함께 배포한다(SIL OFL 1.1
  // 조건 — 폰트와 함께 라이선스 사본을 배포해야 함). OTF(CFF)는 fontkit
  // 임베드 단계에서 에러가 나므로 반드시 TTF(glyf)를 써야 한다.
  const regularBytes = await fetch('/fonts/pretendard-regular.ttf').then((r) =>
    r.arrayBuffer(),
  );
  const boldBytes = await fetch('/fonts/pretendard-bold.ttf').then((r) =>
    r.arrayBuffer(),
  );

  return {
    regular: await pdfDoc.embedFont(regularBytes, { subset: false }),
    bold: await pdfDoc.embedFont(boldBytes, { subset: false }),
    mono: await pdfDoc.embedFont(StandardFonts.Courier),
  };
}

/* ────────────────────────────────────────────────────────────────
 * PdfCursor — 페이지 넘김/줄바꿈을 담당하는 레이아웃 헬퍼.
 *
 * docx-builder.ts에는 이 역할이 필요 없었다(Word가 자동 처리). pdf-lib은
 * "이 페이지의 어디까지 썼는지"를 직접 추적해야 하므로, 모든 draw 계열
 * 함수는 이 커서를 통해서만 그린다 — 개별 섹션 코드가 y좌표를 직접
 * 계산하지 않도록 하는 게 목적.
 * ──────────────────────────────────────────────────────────────── */

/** docx-builder.ts의 STATUS_STYLE/SEVERITY_COLOR와 동일한 hex 문자열('B91C1C')을
 *  pdf-lib의 rgb(0~1 range)로 변환. 두 빌더가 같은 hex 소스를 쓰게 하기 위한 유틸. */
function hexToRgb01(hex: string): [number, number, number] {
  const n = parseInt(hex, 16);
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
}

/** 모서리가 둥근 사각형의 SVG path 문자열(로컬 좌표, 원점은 좌상단·y는
 *  아래로 증가). drawSvgPath(path, {x, y: top, ...})에 그대로 넘기면
 *  top-left가 (x, top)에 오고 아래로 펼쳐진다 — pdf-lib 좌표계에서 실제
 *  렌더링으로 확인한 동작. */
function roundedRectPath(width: number, height: number, radius: number): string {
  const r = Math.min(radius, width / 2, height / 2);
  return (
    `M ${r} 0 L ${width - r} 0 Q ${width} 0 ${width} ${r} ` +
    `L ${width} ${height - r} Q ${width} ${height} ${width - r} ${height} ` +
    `L ${r} ${height} Q 0 ${height} 0 ${height - r} ` +
    `L 0 ${r} Q 0 0 ${r} 0 Z`
  );
}

class PdfCursor {
  private pdfDoc: import('pdf-lib').PDFDocument;
  private fonts: KoreanFontSet;
  /** pdf-lib의 rgb()는 동적 import 스코프 안에서만 얻을 수 있어 생성자로 주입받는다. */
  private rgbFn: (r: number, g: number, b: number) => import('pdf-lib').Color;
  page: import('pdf-lib').PDFPage;
  y: number;

  constructor(
    pdfDoc: import('pdf-lib').PDFDocument,
    fonts: KoreanFontSet,
    rgbFn: (r: number, g: number, b: number) => import('pdf-lib').Color,
  ) {
    this.pdfDoc = pdfDoc;
    this.fonts = fonts;
    this.rgbFn = rgbFn;
    this.page = pdfDoc.addPage([PAGE.width, PAGE.height]);
    this.y = PAGE.height - PAGE.marginTop;
  }

  /** hex 문자열('B91C1C') → pdf-lib Color. 섹션 코드가 hexToRgb01을 직접
   *  안 부르고 이 메서드 하나로 색을 얻게 해서 rgbFn 주입을 캡슐화한다. */
  color(hex: string): import('pdf-lib').Color {
    const [r, g, b] = hexToRgb01(hex);
    return this.rgbFn(r, g, b);
  }

  /** regular/bold PDFFont 조회 — drawTable/drawBadge 등 cursor 밖에서
   *  텍스트를 직접 그려야 하는 헬퍼가 private fonts 필드에 접근할 수 있게. */
  font(bold = false): import('pdf-lib').PDFFont {
    return bold ? this.fonts.bold : this.fonts.regular;
  }

  /** 통제항목 코드/Commit 해시 전용 고정폭 폰트(Courier, ASCII만). */
  monoFont(): import('pdf-lib').PDFFont {
    return this.fonts.mono;
  }

  /** 폭 측정 전용 — 줄바꿈 없이 한 줄 텍스트의 폭(pt)만 필요할 때(뱃지 등). */
  textWidth(text: string, size: number, bold = false): number {
    return this.font(bold).widthOfTextAtSize(text, size);
  }

  /** 새 페이지가 필요한지 확인하고, 필요하면 만든다. 표 등 "이 블록은 페이지
   *  중간에서 끊기면 안 됨"(break-inside: avoid 대응)인 경우 requiredHeight로
   *  블록 전체 높이를 넘겨 미리 새 페이지로 넘긴다.
   *  반환값: 새 페이지를 만들었으면 true — 표 헤더 재출력 여부 판단에 사용. */
  ensureSpace(requiredHeight: number): boolean {
    if (this.y - requiredHeight < PAGE.marginBottom) {
      this.page = this.pdfDoc.addPage([PAGE.width, PAGE.height]);
      this.y = PAGE.height - PAGE.marginTop;
      return true;
    }
    return false;
  }

  /** 텍스트를 폭에 맞춰 줄바꿈만 계산 (그리지 않음) — 표 셀 높이를 미리
   *  알아야 ensureSpace에 넘길 수 있어서 wrap과 draw를 분리해둔다.
   *  공백(어절) 단위로 먼저 줄바꿈하고, 한 단어(어절) 자체가 셀 폭보다 긴
   *  경우에만 그 단어 안에서 글자 단위로 잘라 내려간다 — "전체 / 를"처럼
   *  어절 중간이 끊기지 않도록. */
  wrapText(text: string, maxWidth: number, size: number, bold = false): string[] {
    const font = bold ? this.fonts.bold : this.fonts.regular;
    const lines: string[] = [];
    let current = '';

    const pushCurrent = (): void => {
      if (current.length > 0) {
        lines.push(current);
        current = '';
      }
    };

    for (const word of text.split(' ')) {
      if (word === '') continue;
      const trial = current.length > 0 ? `${current} ${word}` : word;
      if (font.widthOfTextAtSize(trial, size) <= maxWidth) {
        current = trial;
        continue;
      }
      pushCurrent();
      if (font.widthOfTextAtSize(word, size) <= maxWidth) {
        current = word;
        continue;
      }
      // 단어 자체가 셀 폭보다 긴 경우(fallback): 글자 단위 그리디 래핑.
      let sub = '';
      for (const ch of Array.from(word)) {
        const subTrial = sub + ch;
        if (font.widthOfTextAtSize(subTrial, size) > maxWidth && sub.length > 0) {
          lines.push(sub);
          sub = ch;
        } else {
          sub = subTrial;
        }
      }
      current = sub;
    }
    pushCurrent();
    if (lines.length === 0) lines.push('');
    return lines;
  }

  /** wrapText 결과를 그리지 않고 높이만 계산 — drawTable이 ensureSpace에
   *  넘길 행 높이를 미리 알아야 할 때 씀(그려버리면 되돌릴 수 없으므로). */
  measureWrappedHeight(text: string, maxWidth: number, size: number, bold = false): number {
    const lines = this.wrapText(text, maxWidth, size, bold);
    return lines.length * size * LINE_HEIGHT_RATIO;
  }

  /** 줄바꿈된 텍스트 블록을 현재 커서 위치부터 그리고, y를 소비한 만큼 내린다.
   *  페이지 경계를 넘으면 자동으로 새 페이지를 만들고 이어 그린다(표 안이 아닌
   *  일반 본문에서는 문단이 페이지 중간에 걸쳐도 무방). */
  drawWrappedText(
    text: string,
    opts: { size?: number; bold?: boolean; color?: string; maxWidth?: number; x?: number } = {},
  ): void {
    const size = opts.size ?? FONT_SIZE.body;
    const font = opts.bold ? this.fonts.bold : this.fonts.regular;
    const maxWidth = opts.maxWidth ?? CONTENT_WIDTH;
    const x = opts.x ?? PAGE.marginLeft;
    const lineHeight = size * LINE_HEIGHT_RATIO;
    const lines = this.wrapText(text, maxWidth, size, opts.bold);

    for (const line of lines) {
      this.ensureSpace(lineHeight);
      this.page.drawText(line, {
        x,
        y: this.y - size,
        size,
        font,
        color: opts.color ? this.color(opts.color) : undefined,
      });
      this.y -= lineHeight;
    }
  }

  /** 단일 행 사각형을 채운다 — 표 헤더 밑줄/구분선 등 각진 사각형에 공용으로 씀.
   *  y는 사각형의 "위쪽" 기준(this.y 관례와 통일), 실제 pdf-lib 좌표는 y - height. */
  drawRect(x: number, y: number, width: number, height: number, fillHex: string): void {
    this.page.drawRectangle({
      x,
      y: y - height,
      width,
      height,
      color: this.color(fillHex),
    });
  }

  /** 모서리가 둥근 사각형 — 진단 정보 박스/KPI 카드/안내 박스/조치 카드처럼
   *  기준 PDF에서 카드로 보이는 블록 전용. y는 "위쪽" 기준(drawRect와 동일 관례). */
  drawRoundedRect(
    x: number,
    y: number,
    width: number,
    height: number,
    radius: number,
    opts: { fill?: string; borderColor?: string; borderWidth?: number } = {},
  ): void {
    this.page.drawSvgPath(roundedRectPath(width, height, radius), {
      x,
      y,
      color: opts.fill ? this.color(opts.fill) : undefined,
      borderColor: opts.borderColor ? this.color(opts.borderColor) : undefined,
      borderWidth: opts.borderColor ? (opts.borderWidth ?? 1) : undefined,
    });
  }

  /** 지정한 높이만큼 여백만 소비 (섹션 간 spacing 재현용, docx의 spacing.before/after 대응). */
  addGap(height: number): void {
    this.y -= height;
  }
}

/* ────────────────────────────────────────────────────────────────
 * 뱃지 — docx-builder.ts의 pillShading에 대응. 짧은 한 줄 라벨 전용
 * (KPI 박스 숫자/제목처럼 여러 줄이 필요한 건 drawWrappedText를 직접 씀).
 * 기준 PDF의 CRITICAL/HIGH·판정 뱃지가 스타디움(pill) 모양이라
 * drawRoundedRect(radius = 높이/2)로 그린다.
 * ──────────────────────────────────────────────────────────────── */

/** 배경 pill + 그 위 텍스트 한 줄. 뱃지(CRITICAL/HIGH, 판정 라벨, 섹션
 *  건수 등)에 씀. topY를 명시적으로 받는다(cursor.y에 암묵적으로 기대지
 *  않음 — 표 셀 안처럼 cursor.y와 다른 위치에 그려야 하는 경우가 있어서).
 *  반환값: 이 뱃지가 차지한 폭 — 여러 뱃지를 가로로 나열하거나 오른쪽
 *  정렬할 때 다음/이전 x 계산용. */
function drawBadge(
  cursor: PdfCursor,
  x: number,
  topY: number,
  text: string,
  opts: { size: number; textColor: string; fillColor: string; bold?: boolean; borderColor?: string },
): number {
  const paddingX = 7;
  const paddingY = 3;
  const textWidth = cursor.textWidth(text, opts.size, opts.bold);
  const badgeWidth = textWidth + paddingX * 2;
  const badgeHeight = opts.size + paddingY * 2;

  cursor.drawRoundedRect(x, topY, badgeWidth, badgeHeight, badgeHeight / 2, {
    fill: opts.fillColor,
    // 조치 카드의 CRITICAL/HIGH 심각도 뱃지만 얇은 테두리가 있는 pill로
    // 렌더링된다. 판정/건수 뱃지는 테두리가 없어 borderColor를 생략한다.
    borderColor: opts.borderColor,
    borderWidth: opts.borderColor ? 0.75 : undefined,
  });
  cursor.page.drawText(text, {
    x: x + paddingX,
    y: topY - badgeHeight + paddingY + opts.size * 0.22, // 대략적인 베이스라인 보정
    size: opts.size,
    font: cursor.font(opts.bold),
    color: cursor.color(opts.textColor),
  });
  return badgeWidth;
}

/* ────────────────────────────────────────────────────────────────
 * 혼합 스타일(굵게/색) 한 문단 — "자동 분석 대상인 14개" 같은 인라인
 * 강조와 "위험 요약  <내용>" 같은 라벨+본문 배색을 표현하기 위한 헬퍼.
 * drawWrappedText는 문단 전체가 단일 스타일이라 이 용도엔 못 쓴다.
 * 기준 PDF의 요약 문단·조치 카드 라벨 줄이 이 방식(라벨/숫자만 다른
 * 색·굵기)이라 별도로 둔다.
 * ──────────────────────────────────────────────────────────────── */

interface TextRun {
  text: string;
  bold?: boolean;
  color?: string;
}

interface RunChar {
  ch: string;
  bold: boolean;
  color?: string;
}

/** runs를 글자 단위로 펼치되 스타일 태그를 유지 — wrapText의 글자 단위
 *  래핑과 동일한 방식으로 줄바꿈해야 러다이트한 위치에서 안 끊기므로. */
function flattenRuns(runs: TextRun[]): RunChar[] {
  const out: RunChar[] = [];
  for (const run of runs) {
    for (const ch of Array.from(run.text)) {
      out.push({ ch, bold: run.bold === true, color: run.color });
    }
  }
  return out;
}

/** 혼합 스타일 문단을 줄바꿈해 그리고, y를 소비한 만큼 내린다. 한 줄 안에서도
 *  스타일이 여러 번 바뀔 수 있어 "연속된 같은 스타일 구간"별로 나눠 그린다
 *  (드로우 콜을 글자 단위로 쪼개면 커닝이 사라져 품질이 떨어지므로). */
function drawRuns(
  cursor: PdfCursor,
  runs: TextRun[],
  opts: { size?: number; maxWidth?: number; x?: number; defaultColor?: string } = {},
): void {
  const size = opts.size ?? FONT_SIZE.body;
  const maxWidth = opts.maxWidth ?? CONTENT_WIDTH;
  const x0 = opts.x ?? PAGE.marginLeft;
  const lineHeight = size * LINE_HEIGHT_RATIO;

  const chars = flattenRuns(runs);
  const lines: RunChar[][] = [];
  let current: RunChar[] = [];
  let currentWidth = 0;
  for (const rc of chars) {
    const w = cursor.textWidth(rc.ch, size, rc.bold);
    if (currentWidth + w > maxWidth && current.length > 0) {
      lines.push(current);
      current = [rc];
      currentWidth = w;
    } else {
      current.push(rc);
      currentWidth += w;
    }
  }
  lines.push(current);

  for (const line of lines) {
    cursor.ensureSpace(lineHeight);
    let x = x0;
    let i = 0;
    while (i < line.length) {
      let j = i + 1;
      while (
        j < line.length &&
        line[j].bold === line[i].bold &&
        line[j].color === line[i].color
      ) {
        j += 1;
      }
      const segment = line
        .slice(i, j)
        .map((rc) => rc.ch)
        .join('');
      cursor.page.drawText(segment, {
        x,
        y: cursor.y - size,
        size,
        font: cursor.font(line[i].bold),
        color: cursor.color(line[i].color ?? opts.defaultColor ?? '0F172A'),
      });
      x += cursor.textWidth(segment, size, line[i].bold);
      i = j;
    }
    cursor.y -= lineHeight;
  }
}

/* ────────────────────────────────────────────────────────────────
 * 표 — docx-builder.ts의 headerCell/bodyCell/resultsTable에 대응.
 * 페이지 넘김 시 헤더 행을 다시 그리는 것까지 포함(브라우저 thead 반복과 동일 목적).
 *
 * 기준 PDF의 표는 셀 배경(zebra)이 없고 행 사이 얇은 구분선만 있는
 * 스타일이라, 배경 채우기 대신 구분선을 그린다. 판정 컬럼은 pill 뱃지로,
 * 통제항목 컬럼은 모노스페이스로 그릴 수 있게 컬럼별 렌더 모드를 둔다.
 * ──────────────────────────────────────────────────────────────── */

interface TableColumn {
  header: string;
  widthPercent: number; // CONTENT_WIDTH 대비 비율, docx-builder.ts RESULT_COLUMN_WIDTH와 동일 단위
  mono?: boolean; // 통제항목 컬럼 전용 — 값은 줄바꿈 없이 한 줄, Courier로 그린다
}

interface TableCellStyle {
  color?: string;
  bold?: boolean;
  /** 판정 컬럼처럼 텍스트가 아니라 색 pill로 그려야 하는 셀. 지정하면
   *  color/bold는 pill 안 텍스트 스타일로 쓰인다(기본: bold). */
  badgeFill?: string;
}

interface DrawTableOptions {
  columns: TableColumn[];
  rows: string[][]; // rows[i][j] — 셀 텍스트
  cellStyles?: TableCellStyle[][]; // rows와 같은 shape, 생략 시 기본 스타일
}

const CELL_PADDING_X = 6;
const CELL_PADDING_Y = 6;

/** 컬럼 폭(pt) 배열 계산 — widthPercent 합이 100이 아니어도 비례 배분한다. */
function computeColumnWidths(columns: TableColumn[]): number[] {
  const totalPercent = columns.reduce((sum, c) => sum + c.widthPercent, 0);
  return columns.map((c) => (c.widthPercent / totalPercent) * CONTENT_WIDTH);
}

/** 헤더 행 하나를 현재 페이지 상단(cursor 위치)에 그린다. 표가 페이지를
 *  넘길 때마다 다시 호출되는 부분 — 브라우저 `thead { display: table-header-group }`
 *  와 같은 목적. 기준 PDF는 헤더에 배경색이 없고 밑줄 하나만 있다. */
function drawTableHeader(cursor: PdfCursor, columns: TableColumn[], widths: number[]): void {
  const headerHeight = FONT_SIZE.body * LINE_HEIGHT_RATIO + CELL_PADDING_Y;
  cursor.ensureSpace(headerHeight + 1);
  let x = PAGE.marginLeft;
  for (let i = 0; i < columns.length; i++) {
    cursor.page.drawText(columns[i].header, {
      x: x + CELL_PADDING_X,
      y: cursor.y - FONT_SIZE.body,
      size: FONT_SIZE.body,
      font: cursor.font(true),
      color: cursor.color('334155'),
    });
    x += widths[i];
  }
  cursor.y -= headerHeight;
  cursor.drawRect(PAGE.marginLeft, cursor.y, CONTENT_WIDTH, 1, 'CBD5E1');
  cursor.y -= 1;
}

/** 표 전체를 그린다 — 행마다 필요한 높이를 먼저 재고(measureWrappedHeight로
 *  각 셀의 줄 수를 확인해 가장 긴 셀 기준), ensureSpace로 새 페이지 여부를
 *  판단해서 넘어갔으면 헤더 행을 그 페이지 상단에 다시 그린다. */
function drawTable(cursor: PdfCursor, options: DrawTableOptions): void {
  const widths = computeColumnWidths(options.columns);

  drawTableHeader(cursor, options.columns, widths);

  options.rows.forEach((row, rowIndex) => {
    const rowLineCounts = row.map((cellText, colIndex) =>
      options.columns[colIndex].mono
        ? 1
        : cursor.wrapText(cellText, widths[colIndex] - CELL_PADDING_X * 2, FONT_SIZE.body).length,
    );
    const maxLines = Math.max(1, ...rowLineCounts);
    const rowHeight = maxLines * FONT_SIZE.body * LINE_HEIGHT_RATIO + CELL_PADDING_Y * 1.6;

    const pageBroke = cursor.ensureSpace(rowHeight + 1);
    if (pageBroke) {
      drawTableHeader(cursor, options.columns, widths);
    }

    let x = PAGE.marginLeft;
    row.forEach((cellText, colIndex) => {
      const column = options.columns[colIndex];
      const style = options.cellStyles?.[rowIndex]?.[colIndex];
      const textY = cursor.y - CELL_PADDING_Y - FONT_SIZE.body;

      if (style?.badgeFill) {
        drawBadge(cursor, x + CELL_PADDING_X, cursor.y - (CELL_PADDING_Y - 1), cellText, {
          size: FONT_SIZE.small,
          textColor: style.color ?? '334155',
          fillColor: style.badgeFill,
          bold: true,
        });
      } else if (column.mono) {
        cursor.page.drawText(cellText, {
          x: x + CELL_PADDING_X,
          y: textY,
          size: FONT_SIZE.body,
          font: cursor.monoFont(),
          color: cursor.color(style?.color ?? '475569'),
        });
      } else {
        const lines = cursor.wrapText(cellText, widths[colIndex] - CELL_PADDING_X * 2, FONT_SIZE.body, style?.bold);
        const font = cursor.font(style?.bold);
        lines.forEach((line, lineIndex) => {
          cursor.page.drawText(line, {
            x: x + CELL_PADDING_X,
            y: textY - lineIndex * FONT_SIZE.body * LINE_HEIGHT_RATIO,
            size: FONT_SIZE.body,
            font,
            color: style?.color ? cursor.color(style.color) : cursor.color('1E293B'),
          });
        });
      }
      x += widths[colIndex];
    });

    cursor.y -= rowHeight;
    cursor.drawRect(PAGE.marginLeft, cursor.y, CONTENT_WIDTH, 1, 'F1F5F9');
  });
}

/* ────────────────────────────────────────────────────────────────
 * 표지/메타/KPI/안내 블록 — docx-builder.ts의 대응 헬퍼(metaCell/kpiCell/
 * noticeBlock/sectionHeading)와 같은 목적. pdf-lib에는 표/문단 자동 배치가
 * 없어 drawTable·drawBadge와 마찬가지로 cursor를 통해서만 그린다.
 * ──────────────────────────────────────────────────────────────── */

/** 폭을 넘는 한 줄 텍스트를 말줄임(…)으로 자른다. 메타 그리드처럼 "무조건
 *  한 줄"이어야 하는 값(예 targetRepo가 아주 길 때)에만 쓴다 — 본문
 *  문단은 drawWrappedText의 여러 줄 래핑을 그대로 쓰면 된다.
 *  measure는 폰트별로 다른 폭 측정 함수를 주입받는다(모노 값은 Courier
 *  폭이 Pretendard와 달라서 cursor.textWidth 하나로 통일할 수 없음). */
function truncateToWidth(text: string, maxWidth: number, measure: (t: string) => number): string {
  if (measure(text) <= maxWidth) return text;
  const ellipsis = '…';
  let result = '';
  for (const ch of Array.from(text)) {
    const trial = result + ch + ellipsis;
    if (measure(trial) > maxWidth) break;
    result += ch;
  }
  return result + ellipsis;
}

/** 가운데 정렬 한 줄 텍스트 — 표지 제목/부제 전용(ismsp-audit-report.tsx
 *  <header className="text-center">에 대응). 줄바꿈은 하지 않는다. */
function drawCenteredText(
  cursor: PdfCursor,
  text: string,
  opts: { size: number; bold?: boolean; color?: string },
): void {
  const lineHeight = opts.size * LINE_HEIGHT_RATIO;
  cursor.ensureSpace(lineHeight);
  const width = cursor.textWidth(text, opts.size, opts.bold);
  const x = PAGE.marginLeft + Math.max(0, (CONTENT_WIDTH - width) / 2);
  cursor.page.drawText(text, {
    x,
    y: cursor.y - opts.size,
    size: opts.size,
    font: cursor.font(opts.bold),
    color: opts.color ? cursor.color(opts.color) : undefined,
  });
  cursor.y -= lineHeight;
}

/** 가운데 정렬 + 글자 간격(tracking) — 기준 PDF의 eyebrow("INTERNAL ·
 *  보안 분석 보고서")처럼 영문 라벨 부분만 자간을 넓게 주는 텍스트 전용.
 *  pdf-lib에 letter-spacing 옵션이 없어 글자를 한 자씩 그려 직접 벌린다.
 *  tracking은 ASCII 문자 뒤에만 적용한다 — 한글까지 한 글자씩 벌리면
 *  "보 안 분 석 보 고 서"처럼 부자연스러워지므로, 한글/기타 비ASCII
 *  문자는 원래 자간(0)으로 붙여 그린다. */
function drawTrackedCenteredText(
  cursor: PdfCursor,
  text: string,
  opts: { size: number; color?: string; tracking: number },
): void {
  const lineHeight = opts.size * LINE_HEIGHT_RATIO;
  cursor.ensureSpace(lineHeight);
  const chars = Array.from(text);
  const isAscii = (ch: string): boolean => ch.codePointAt(0)! < 128;
  const widths = chars.map((ch) => cursor.textWidth(ch, opts.size));
  const gaps = chars.map((ch, i) => (i < chars.length - 1 && isAscii(ch) ? opts.tracking : 0));
  const totalWidth = widths.reduce((a, b) => a + b, 0) + gaps.reduce((a, b) => a + b, 0);
  let x = PAGE.marginLeft + Math.max(0, (CONTENT_WIDTH - totalWidth) / 2);
  const color = opts.color ? cursor.color(opts.color) : undefined;
  chars.forEach((ch, i) => {
    cursor.page.drawText(ch, { x, y: cursor.y - opts.size, size: opts.size, font: cursor.font(false), color });
    x += widths[i] + gaps[i];
  });
  cursor.y -= lineHeight;
}

/** 좌측 색 막대 + 굵은 제목(+선택적 pill 뱃지) — ismsp-audit-report.tsx의
 *  Section 컴포넌트(bar + "N. 제목" + count pill)와 동일한 시각 구성. */
function drawSectionHeading(
  cursor: PdfCursor,
  text: string,
  opts?: { barColor?: string; badge?: { text: string; textColor: string; fillColor: string } },
): void {
  const barColor = opts?.barColor ?? '0F172A';
  const barHeight = FONT_SIZE.h1;
  cursor.addGap(18);
  cursor.ensureSpace(barHeight + 8);
  cursor.drawRect(PAGE.marginLeft, cursor.y, 3, barHeight, barColor);
  cursor.page.drawText(text, {
    x: PAGE.marginLeft + 3 + 8,
    y: cursor.y - barHeight + 2,
    size: FONT_SIZE.h1,
    font: cursor.font(true),
    color: cursor.color('0F172A'),
  });
  if (opts?.badge) {
    const titleWidth = cursor.textWidth(text, FONT_SIZE.h1, true);
    drawBadge(cursor, PAGE.marginLeft + 3 + 8 + titleWidth + 8, cursor.y, opts.badge.text, {
      size: FONT_SIZE.small,
      textColor: opts.badge.textColor,
      fillColor: opts.badge.fillColor,
      bold: true,
    });
  }
  cursor.y -= barHeight + 8;
}

/** 제목(굵게, 검정) + 본문(회색) — docx-builder.ts noticeBlock과 같은 문구
 *  구성이되, 기준 PDF처럼 연한 회색 배경의 둥근 박스 안에 패딩을 두고 그린다. */
function drawNoticeBlock(cursor: PdfCursor, title: string, body: string): void {
  cursor.addGap(10);
  const padding = 14;
  const innerWidth = CONTENT_WIDTH - padding * 2;
  const titleLineHeight = FONT_SIZE.body * LINE_HEIGHT_RATIO;
  const bodyLines = cursor.wrapText(body, innerWidth, NOTICE_BODY_SIZE);
  const bodyLineHeight = NOTICE_BODY_SIZE * LINE_HEIGHT_RATIO;
  const boxHeight = padding * 2 + titleLineHeight + bodyLines.length * bodyLineHeight;

  cursor.ensureSpace(boxHeight);
  const top = cursor.y;
  cursor.drawRoundedRect(PAGE.marginLeft, top, CONTENT_WIDTH, boxHeight, CARD_RADIUS, {
    fill: 'F8FAFC',
    borderColor: 'E2E8F0',
  });

  cursor.y = top - padding;
  cursor.drawWrappedText(title, {
    size: FONT_SIZE.body,
    bold: true,
    color: '0F172A',
    x: PAGE.marginLeft + padding,
    maxWidth: innerWidth,
  });
  cursor.drawWrappedText(body, {
    size: NOTICE_BODY_SIZE,
    color: '475569',
    x: PAGE.marginLeft + padding,
    maxWidth: innerWidth,
  });
  cursor.y = top - boxHeight;
}

/** 진단 정보 2x2 그리드 — docx-builder.ts metaTable(metaCell)에 대응.
 *  pairs는 [라벨, 값, mono?] 4개(2열 x 2행)를 가정한다. mono=true인 값
 *  (진단 대상 repo, Commit)은 기준 PDF와 동일하게 Courier로 그린다. */
function drawMetaGrid(
  cursor: PdfCursor,
  pairs: { label: string; value: string; mono?: boolean }[],
): void {
  const cols = 2;
  const rowHeight = 36;
  const colWidth = CONTENT_WIDTH / cols;
  const rows = Math.ceil(pairs.length / cols);
  const gridHeight = rowHeight * rows;

  cursor.ensureSpace(gridHeight);
  const top = cursor.y;
  const page = cursor.page;
  const borderColor = cursor.color('E2E8F0');

  cursor.drawRoundedRect(PAGE.marginLeft, top, CONTENT_WIDTH, gridHeight, CARD_RADIUS, {
    borderColor: 'E2E8F0',
  });
  if (cols > 1) {
    page.drawLine({
      start: { x: PAGE.marginLeft + colWidth, y: top },
      end: { x: PAGE.marginLeft + colWidth, y: top - gridHeight },
      thickness: 1,
      color: borderColor,
    });
  }
  if (rows > 1) {
    page.drawLine({
      start: { x: PAGE.marginLeft, y: top - rowHeight },
      end: { x: PAGE.marginLeft + CONTENT_WIDTH, y: top - rowHeight },
      thickness: 1,
      color: borderColor,
    });
  }

  pairs.forEach(({ label, value, mono }, i) => {
    const col = i % cols;
    const row = Math.floor(i / cols);
    const cellX = PAGE.marginLeft + col * colWidth + 14;
    const cellTop = top - row * rowHeight;
    const maxWidth = colWidth - 28;
    page.drawText(label, {
      x: cellX,
      y: cellTop - 14,
      size: FONT_SIZE.small,
      font: cursor.font(false),
      color: cursor.color('94A3B8'),
    });
    const valueFont = mono ? cursor.monoFont() : cursor.font(false);
    const valueSize = FONT_SIZE.body;
    const measure = (t: string) => valueFont.widthOfTextAtSize(t, valueSize);
    const displayValue = truncateToWidth(value, maxWidth, measure);
    page.drawText(displayValue, {
      x: cellX,
      y: cellTop - 29,
      size: valueSize,
      font: valueFont,
      color: cursor.color('1E293B'),
    });
  });

  cursor.y = top - gridHeight;
  cursor.addGap(10);
}

/** KPI 카드 한 줄 — docx-builder.ts statTable(kpiCell)에 대응. 균등 폭
 *  둥근 카드로 나누고 4장 모두 배경을 채운다(기준 PDF와 동일 — "중립"
 *  카드도 옅은 회색 배경, 흰 배경/테두리만 있는 카드는 없다). */
function drawKpiRow(
  cursor: PdfCursor,
  cards: { label: string; value: string; fill: string; valueColor?: string }[],
): void {
  const gap = 8;
  const cardHeight = 52;
  const cardWidth = (CONTENT_WIDTH - gap * (cards.length - 1)) / cards.length;

  cursor.ensureSpace(cardHeight);
  const top = cursor.y;

  cards.forEach((card, i) => {
    const x = PAGE.marginLeft + i * (cardWidth + gap);
    cursor.drawRoundedRect(x, top, cardWidth, cardHeight, CARD_RADIUS, { fill: card.fill });

    const valueSize = FONT_SIZE.kpiValue;
    const valueWidth = cursor.textWidth(card.value, valueSize, true);
    cursor.page.drawText(card.value, {
      x: x + (cardWidth - valueWidth) / 2,
      y: top - 23,
      size: valueSize,
      font: cursor.font(true),
      color: card.valueColor ? cursor.color(card.valueColor) : cursor.color('0F172A'),
    });

    const labelSize = FONT_SIZE.small + 0.2;
    const labelWidth = cursor.textWidth(card.label, labelSize);
    cursor.page.drawText(card.label, {
      x: x + (cardWidth - labelWidth) / 2,
      y: top - 41,
      size: labelSize,
      font: cursor.font(false),
      color: cursor.color('475569'),
    });
  });

  cursor.y = top - cardHeight;
  cursor.addGap(6);
}

/** 2. 조치 필요 항목 카드 목록 — ismsp-audit-report.tsx ActionCard /
 *  docx-builder.ts actionSection과 동일한 정보(통제항목ID·이름·심각도
 *  뱃지·위험 요약·개선 권고)를, 기준 PDF와 같이 둥근 테두리 카드 안에
 *  패딩을 두고 순서대로 그린다. */
function drawActionItems(cursor: PdfCursor, items: readonly IsmsPControlResult[]): void {
  const padding = 12;
  const innerX = PAGE.marginLeft + padding;
  const innerWidth = CONTENT_WIDTH - padding * 2;

  for (const c of items) {
    const primary = c.findings[0];

    // 카드 높이를 먼저 계산해 페이지 중간에서 끊기지 않게 한다
    // (표의 ensureSpace(rowHeight)와 같은 목적 — break-inside: avoid 대응).
    const headerLineHeight = ACTION_ITEM_TITLE_SIZE * LINE_HEIGHT_RATIO;
    const riskLines = primary
      ? cursor.wrapText(`위험 요약  ${primary.titleKo}`, innerWidth, ACTION_ITEM_BODY_SIZE).length
      : 0;
    const remediationText = c.remediationKo
      ? `개선 권고  ${c.remediationKo}`
      : remediationFallbackText(c);
    const remediationLines = cursor.wrapText(remediationText, innerWidth, ACTION_ITEM_BODY_SIZE).length;
    const smallLineHeight = ACTION_ITEM_BODY_SIZE * LINE_HEIGHT_RATIO;
    const cardHeight =
      padding * 2 + headerLineHeight + riskLines * smallLineHeight + remediationLines * smallLineHeight + 4;

    cursor.ensureSpace(cardHeight + 10);
    const top = cursor.y;
    cursor.drawRoundedRect(PAGE.marginLeft, top, CONTENT_WIDTH, cardHeight, CARD_RADIUS, {
      borderColor: 'E2E8F0',
    });

    // 헤더 줄: 통제항목 코드(모노) + 이름(굵게) + 심각도 뱃지(카드 오른쪽 정렬)
    const headerY = top - padding;
    cursor.page.drawText(c.controlId, {
      x: innerX,
      y: headerY - ACTION_ITEM_TITLE_SIZE,
      size: ACTION_ITEM_ID_SIZE,
      font: cursor.monoFont(),
      color: cursor.color('64748B'),
    });
    const idWidth = cursor.monoFont().widthOfTextAtSize(c.controlId, ACTION_ITEM_ID_SIZE);

    cursor.page.drawText(c.controlNameKo, {
      x: innerX + idWidth + 8,
      y: headerY - ACTION_ITEM_TITLE_SIZE,
      size: ACTION_ITEM_TITLE_SIZE,
      font: cursor.font(true),
      color: cursor.color('0F172A'),
    });

    if (primary) {
      const severityKey = primary.severity.toLowerCase();
      const severityStyle = SEVERITY_COLOR[severityKey] ?? SEVERITY_COLOR_FALLBACK;
      const badgeText = primary.severity.toUpperCase();
      const badgeWidthEstimate = cursor.textWidth(badgeText, FONT_SIZE.small, true) + 14; // paddingX*2(drawBadge와 동일 7*2)
      const badgeX = PAGE.marginLeft + CONTENT_WIDTH - padding - badgeWidthEstimate;
      drawBadge(cursor, badgeX, headerY, badgeText, {
        size: FONT_SIZE.small,
        textColor: severityStyle.text,
        fillColor: severityStyle.bg,
        borderColor: severityStyle.text,
        bold: true,
      });
    }
    cursor.y = headerY - headerLineHeight;

    if (primary) {
      drawRuns(
        cursor,
        [
          { text: '위험 요약  ', color: '64748B' },
          { text: primary.titleKo, color: '334155' },
        ],
        { size: ACTION_ITEM_BODY_SIZE, x: innerX, maxWidth: innerWidth },
      );
    }
    if (c.remediationKo) {
      drawRuns(
        cursor,
        [
          { text: '개선 권고  ', color: '64748B' },
          { text: c.remediationKo, color: '334155' },
        ],
        { size: ACTION_ITEM_BODY_SIZE, x: innerX, maxWidth: innerWidth },
      );
    } else {
      cursor.drawWrappedText(remediationFallbackText(c), {
        size: ACTION_ITEM_BODY_SIZE,
        color: '64748B',
        x: innerX,
        maxWidth: innerWidth,
      });
    }

    cursor.y = top - cardHeight;
    cursor.addGap(10);
  }
}

/* ────────────────────────────────────────────────────────────────
 * Entry point
 * ──────────────────────────────────────────────────────────────── */

/** Builds the ISMS-P audit report as a .pdf Blob. */
export async function buildPdfBlob(report: IsmsPReport): Promise<Blob> {
  const { PDFDocument, rgb } = await import('pdf-lib');

  const pdfDoc = await PDFDocument.create();
  const fonts = await loadKoreanFonts(pdfDoc);
  const cursor = new PdfCursor(pdfDoc, fonts, rgb);

  const controls = sortedControls(report.controls);
  const counts = countByCategory(controls);
  const autoCount = countAutoAnalyzed(controls);
  const manualCount = controls.length - autoCount;
  const satisfiedCount = controls.filter((c) => c.status === 'SATISFIED').length;
  const actionItems = controls.filter((c) => matchesCategory(c, 'ACTION_REQUIRED'));
  const autoItems = controls.filter(isAutoAnalyzed);
  const analyzedAt = formatReportDate(report.metadata.analyzedAt);

  // 표지
  drawTrackedCenteredText(cursor, REPORT_EYEBROW, { size: FONT_SIZE.small, color: '94A3B8', tracking: 1.6 });
  cursor.addGap(10);
  drawCenteredText(cursor, REPORT_TITLE, { size: FONT_SIZE.title, bold: true, color: '0F172A' });
  cursor.addGap(6);
  drawCenteredText(cursor, REPORT_SUBTITLE, { size: FONT_SIZE.body, color: '64748B' });
  cursor.addGap(14);
  cursor.ensureSpace(20);
  cursor.drawRect(PAGE.marginLeft, cursor.y, CONTENT_WIDTH, 1.5, '0F172A');
  cursor.addGap(18);

  // 진단 정보
  drawMetaGrid(cursor, [
    { label: '진단 대상', value: report.metadata.targetRepo, mono: true },
    { label: 'Commit', value: report.metadata.commitHash.slice(0, 7), mono: true },
    { label: '진단 일시', value: analyzedAt },
    { label: '진단 방식', value: DIAGNOSIS_METHOD },
  ]);

  // 1. 진단 종합 요약
  drawSectionHeading(cursor, '1. 진단 종합 요약');
  drawRuns(
    cursor,
    [
      { text: `전체 ${controls.length}개 통제항목 중 ` },
      { text: `자동 분석 대상인 ${autoCount}개`, bold: true },
      { text: `를 기준으로 진단을 수행한 결과, ` },
      { text: `${satisfiedCount}개 충족`, bold: true },
      { text: ', ' },
      { text: `${counts.ACTION_REQUIRED}개 조치 필요`, bold: true },
      { text: '가 확인되었습니다.' },
    ],
    { size: FONT_SIZE.body, defaultColor: '0F172A' },
  );
  cursor.addGap(6);
  drawKpiRow(cursor, [
    { label: '자동 분석 대상', value: String(autoCount), fill: 'F1F5F9' },
    { label: '충족', value: String(satisfiedCount), fill: 'ECFDF5', valueColor: '15803D' },
    { label: '조치 필요', value: String(counts.ACTION_REQUIRED), fill: 'FFFBEB', valueColor: 'B45309' },
    { label: '자동 분석 제외', value: String(manualCount), fill: 'F1F5F9' },
  ]);
  drawNoticeBlock(cursor, SCOPE_NOTICE_TITLE, SCOPE_NOTICE_BODY);
  cursor.addGap(10);

  // 2. 조치 필요 항목(조건부 — ismsp-audit-report.tsx/docx-builder.ts와 동일 범위)
  if (actionItems.length > 0) {
    drawSectionHeading(cursor, '2. 조치 필요 항목', {
      barColor: 'F59E0B',
      badge: { text: `${actionItems.length}건`, textColor: 'B45309', fillColor: 'FEF3C7' },
    });
    drawActionItems(cursor, actionItems);
  } else {
    drawSectionHeading(cursor, '2. 조치 필요 항목', {
      badge: { text: '0건', textColor: STATUS_STYLE['충족'].color, fillColor: STATUS_STYLE['충족'].bg },
    });
    cursor.drawWrappedText('자동 분석 결과, 현재 조치가 필요한 항목은 확인되지 않았습니다.', {
      size: ACTION_ITEM_BODY_SIZE,
      color: '64748B',
    });
  }

  // 3. 전체 통제항목 결과 — 표(autoItems만, NONE 제외 — 화면/docx와 동일 범위)
  drawSectionHeading(cursor, `3. 전체 통제항목 결과`);
  cursor.drawWrappedText(`자동 분석 ${autoCount}개`, { size: FONT_SIZE.small, color: '94A3B8' });
  cursor.addGap(4);
  drawTable(cursor, {
    columns: [
      { header: '통제항목', widthPercent: 10, mono: true },
      { header: '판정', widthPercent: 13 },
      { header: '분석 범위', widthPercent: 13 },
      { header: '근거 요약', widthPercent: 64 },
    ],
    rows: autoItems.map((c) => [
      c.controlId,
      reportStatusLabel(c),
      COVERAGE_LABEL[c.coverageLevel],
      summarizeRationale(c),
    ]),
    cellStyles: autoItems.map((c) => {
      const label = reportStatusLabel(c);
      const style = STATUS_STYLE[label] ?? STATUS_STYLE_FALLBACK;
      return [{}, { badgeFill: style.bg, color: style.color }, {}, {}];
    }),
  });
  cursor.addGap(10);

  // 보고서 효력 범위 및 안내
  drawSectionHeading(cursor, '보고서 효력 범위 및 안내', { barColor: '94A3B8' });
  drawNoticeBlock(cursor, LEGAL_NOTICE_TITLE, LEGAL_NOTICE_BODY);
  drawNoticeBlock(cursor, MANUAL_NOTICE_TITLE, MANUAL_NOTICE_BODY);

  const bytes = await pdfDoc.save();
  // TS 5.7+의 lib.dom.d.ts에서 Uint8Array.buffer가 ArrayBufferLike(SharedArrayBuffer 포함)로
  // 넓어지면서 BlobPart와 직접 안 맞는 경우가 있어 ArrayBuffer로 명시 캐스팅한다
  // (pdfDoc.save() 결과는 항상 일반 ArrayBuffer 기반이라 런타임 동작엔 영향 없음).
  return new Blob([bytes.buffer as ArrayBuffer], { type: 'application/pdf' });
}
