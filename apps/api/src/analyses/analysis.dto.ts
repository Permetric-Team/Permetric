import {
  IsString,
  IsOptional,
  IsIn,
} from 'class-validator';

/**
 * 대화형 RAG 요청 DTO 는 `chat.dto.ts` 로 옮겼다(ADR D-28 v5 §12).
 *
 * `ValidationPipe({ whitelist: true })` 가 **선언되지 않은 필드를 제거**하므로,
 * v5 가 쓰는 필드(conversationId·viewContext·level·shape·stream)를 전부
 * 선언해야 한다. v1 에서 대화 이력이 서버에 도달조차 못 한 원인이 이것이다.
 * 기존 임포트 경로를 깨지 않기 위해 여기서 그대로 다시 내보낸다.
 */
export { ChatRequestDto, ViewContextDto } from './chat.dto';


export class AnalysisRequestDto {
  @IsString()
  repositoryId!: string;


  @IsString()
  branch!: string;


  @IsIn(['STATIC', 'RUNTIME_ENHANCED'])
  mode!: string;


  @IsOptional()
  @IsString()
  commitSha?: string;


  @IsOptional()
  @IsString()
  rootPath?: string;


  @IsOptional()
  @IsString()
  cloudtrailUploadId?: string;
}


/** PATCH .../findings/:fid/triage — 개인 상태만, 코드·GitHub 무관(3.4). */
export class TriageDto {
  @IsIn(['none', 'reviewed', 'snoozed', 'dismissed'])
  triage!: string;
}