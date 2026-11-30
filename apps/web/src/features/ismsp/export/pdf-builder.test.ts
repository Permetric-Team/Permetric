/**
 * pdf-builder.ts 단위 테스트.
 *
 * loadKoreanFonts()는 런타임에 `fetch('/fonts/pretendard-*.ttf')`로 폰트
 * 바이트를 읽는다(브라우저 환경 가정). jsdom 테스트 환경에는 정적 파일 서버가
 * 없으므로, 이 테스트는 global.fetch를 목으로 바꿔 public/fonts/의 실제 TTF
 * 파일을 디스크에서 읽어 응답한다 — 폰트 임베딩 코드 경로 자체는 실제 바이트로
 * 타는다(제목 문자열 등은 목데이터를 그대로 씀).
 *
 * public/fonts/pretendard-regular.ttf, pretendard-bold.ttf(공식 OFL 배포본)가
 * 실제로 존재해야 이 테스트가 통과한다 — 파일이 없으면 readFileSync에서
 * ENOENT로 실패한다.
 *
 * 디스크 바이트 → ArrayBuffer 변환은 FileReader를 거친다(Buffer.slice로
 * 직접 만든 ArrayBuffer가 아니라, loadKoreanFonts가 런타임에 실제로 받는
 * fetch().arrayBuffer() 결과와 같은 경로를 타게 하기 위함).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import sampleReport from '../api/sample-report.json';
import type { IsmsPReport } from '../api/types';

// import.meta.url 기반 — 이 프로젝트는 ESM("type": "module")이라 __dirname이 없다.
const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const FONTS_DIR = join(CURRENT_DIR, '../../../../public/fonts');

function loadFontBytes(filename: string): Promise<ArrayBuffer> {
  const buf = readFileSync(join(FONTS_DIR, filename));
  const blob = new Blob([buf]);
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.onerror = () => reject(reader.error ?? new Error(`FileReader failed: ${filename}`));
    reader.readAsArrayBuffer(blob);
  });
}

function readBlobAsArrayBuffer(blob: Blob): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.onerror = () => reject(reader.error ?? new Error('FileReader failed to read blob'));
    reader.readAsArrayBuffer(blob);
  });
}

/** 실제 라우팅 없이 두 폰트 경로만 응답하는 fetch 목. */
async function stubFontFetch(): Promise<void> {
  const regular = await loadFontBytes('pretendard-regular.ttf');
  const bold = await loadFontBytes('pretendard-bold.ttf');

  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('pretendard-regular.ttf')) {
        return { arrayBuffer: async () => regular } as Response;
      }
      if (url.endsWith('pretendard-bold.ttf')) {
        return { arrayBuffer: async () => bold } as Response;
      }
      throw new Error(`stubFontFetch: unexpected url ${url}`);
    }),
  );
}

// USE_MOCK/normalizeMock과 무관하게, 이 테스트는 sample-report.json을 직접 쓴다
// (ismsp-source.ts를 거치지 않고 buildPdfBlob 자체만 단위로 검증).
const report = sampleReport as unknown as IsmsPReport;

describe('buildPdfBlob', () => {
  beforeEach(async () => {
    await stubFontFetch();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it(
    'application/pdf Blob을 생성한다',
    async () => {
      const { buildPdfBlob } = await import('./pdf-builder');
      const blob = await buildPdfBlob(report);

      expect(blob).toBeInstanceOf(Blob);
      expect(blob.type).toBe('application/pdf');
      // 표지·진단정보·1~3절·안내 문구가 전부 그려지므로 빈 문서(수백 바이트)보다
      // 충분히 커야 한다 — 정확한 바이트 수보다 "내용이 실제로 그려졌는지"만 확인.
      expect(blob.size).toBeGreaterThan(1000);
    },
    20000,
  );

  it(
    '생성된 PDF를 pdf-lib로 다시 읽으면 페이지가 1개 이상이다',
    async () => {
      const { buildPdfBlob } = await import('./pdf-builder');
      const { PDFDocument } = await import('pdf-lib');

      const blob = await buildPdfBlob(report);
      const bytes = new Uint8Array(await readBlobAsArrayBuffer(blob));
      const reloaded = await PDFDocument.load(bytes);

      expect(reloaded.getPageCount()).toBeGreaterThanOrEqual(1);
    },
    20000,
  );
});
