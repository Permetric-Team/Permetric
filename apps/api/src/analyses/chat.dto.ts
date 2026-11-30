/**
 * 대화형 RAG v5 요청 DTO (ADR D-28 v5 §12).
 *
 * ⚠ 가장 중요한 사실:
 *   `ValidationPipe({ whitelist: true })` 는 **DTO 에 선언되지 않은 필드를
 *   제거한다.** v1 에서 대화 이력이 서버에 도달조차 못 한 원인이 이것이다.
 *   클라이언트가 보내도 선언이 없으면 사라진다.
 *
 * 그래서 v5 가 쓰는 필드는 전부 여기에 명시되어야 한다:
 *   conversationId  후속 질문 해소("그거 어떻게 고쳐?")
 *   viewContext     시각적 지시대명사 해소("저 그래프", "지금 보이는 거")
 *   level           읽기 수준 — 표시 문장만 바꾸며 검증 결과는 불변(G-8)
 *   shape           응답 형태 힌트
 *   stream          SSE 스트리밍 여부
 */
import { Type } from 'class-transformer';
import {
  IsArray,
  IsBoolean,
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  IsUUID,
  MaxLength,
  MinLength,
  ValidateNested,
} from 'class-validator';

export const READING_LEVELS = ['EASY', 'NORMAL', 'EXPERT'] as const;
export type ReadingLevel = (typeof READING_LEVELS)[number];

export const RESPONSE_SHAPES = [
  'BRIEF',
  'STANDARD',
  'TABLE',
  'WALKTHROUGH',
  'REPORT',
  'COMPARISON',
] as const;
export type ResponseShape = (typeof RESPONSE_SHAPES)[number];

export const ACTIVE_VIEWS = [
  'graph',
  'ismsp_report',
  'threats',
  'evidence_card',
  'unused',
  'overview',
] as const;

/**
 * 현재 화면 상태.
 *
 * **근거로는 쓰이지 않는다.** 지시 대상을 좁히는 데만 쓴다 — 화면에 보인다는
 * 사실은 근거가 아니기 때문이다(ADR §4.5). 다만 `activeFilters` 가 걸려 있으면
 * 응답이 그 범위를 명시해야 한다. 부분 집계를 전체처럼 말하는 것은 사실상
 * 허위 진술이다.
 */
export class ViewContextDto {
  @IsOptional()
  @IsString()
  @MaxLength(200)
  route?: string;

  @IsOptional()
  @IsIn(ACTIVE_VIEWS as unknown as string[])
  activeView?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  selectedNodeId?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  selectedPathId?: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  visibleFindingIds?: string[];

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  visibleControlIds?: string[];

  @IsOptional()
  @IsObject()
  activeFilters?: Record<string, string[]>;
}

export class ChatRequestDto {
  @IsString()
  @MinLength(1)
  @MaxLength(2000)
  question!: string;

  /** 후속 질문 해소를 위한 대화 식별자. 없으면 단일 턴으로 처리된다. */
  @IsOptional()
  @IsUUID()
  conversationId?: string;

  /** 사용자가 특정 카드를 열어둔 채 물을 때의 명시적 대상. */
  @IsOptional()
  @IsString()
  @MaxLength(200)
  focusFindingId?: string;

  @IsOptional()
  @IsIn(READING_LEVELS as unknown as string[])
  level?: ReadingLevel;

  @IsOptional()
  @IsIn(RESPONSE_SHAPES as unknown as string[])
  shape?: ResponseShape;

  @IsOptional()
  @ValidateNested()
  @Type(() => ViewContextDto)
  viewContext?: ViewContextDto;

  /** true 면 SSE 로 진행 이벤트를 흘린다. */
  @IsOptional()
  @IsBoolean()
  stream?: boolean;
}

// ─────────────────────────────────────────────────────────────
// 응답 타입 (계약 문서화용 — 런타임 검증 대상 아님)
// ─────────────────────────────────────────────────────────────

export type ClaimKind = 'FACT' | 'ABSENCE' | 'GENERAL' | 'META';

export interface ChatClaim {
  kind: ClaimKind;
  /** 사용자에게 보여줄 문장. 읽기 수준이 적용된다. */
  text: string;
  /** 검증에 쓰인 정확한 문장. 읽기 수준과 무관하게 동일하다(G-8). */
  canonicalText?: string;
  /** 근거 ID. FACT·ABSENCE 는 비어 있을 수 없다(G0). */
  evidenceIds: string[];
  /** ABSENCE 일 때 CONFIRMED(검사했고 없음) 또는 UNKNOWN(못 찾음). */
  absenceType?: 'CONFIRMED' | 'UNKNOWN' | null;
  level?: ReadingLevel;
}

export interface ChatTrust {
  /** 검증에서 제거된 문장 비율. 도구·코퍼스 품질의 선행 지표. */
  hr: number;
  /** 0 정상 · 1 문장제거 · 2 답변강등 · 3 FALLBACK */
  degraded: number;
  toolCalls: number;
  citedCount?: number;
  blocked?: boolean;
  notes?: string[];
}

export interface ChatResponse {
  answer: string;
  status: 'LLM' | 'FALLBACK' | 'BLOCKED';
  sources: Array<{ source: string; id: string; title: string; exhaustive: boolean }>;
  claims: ChatClaim[];
  blocks: Array<Record<string, unknown>>;
  suggestions: string[];
  trust: ChatTrust;
  ladder: string[];
  /** 지시대명사 해소 결과. **사용자에게 노출한다** — 오해를 즉시 교정하도록. */
  resolution?: {
    question: string;
    rewritten: string;
    isFollowUp: boolean;
    ambiguous: boolean;
    resolvedReferences: Array<{ surface: string; resolved: string }>;
  } | null;
  level?: ReadingLevel;
  glossary?: Array<{ term: string; nameKo: string; definitionKo: string; easyKo: string }>;
  awaitingChoice?: boolean;
  blocked?: {
    code: 'SECRET' | 'INJECTION' | 'MISUSE' | 'OFF_TOPIC';
    reasonKo: string;
    alternativeKo: string;
  } | null;
}

/** SSE 이벤트 이름 — ADR §12. */
export type ChatStreamEvent =
  | 'resolved'
  | 'tool_start'
  | 'deterministic'
  | 'claim'
  | 'done'
  | 'error';
