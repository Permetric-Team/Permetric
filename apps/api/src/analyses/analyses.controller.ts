import {
  Controller,
  Post,
  Get,
  Patch,
  Delete,
  Body,
  Param,
  Query,
  Req,
  Res,
  UseGuards,
  Sse,
  HttpCode,
  MessageEvent,
  ForbiddenException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Observable } from 'rxjs';
import { Request, Response } from 'express';
import { SessionGuard } from '../auth/session.guard';
import { CsrfGuard } from '../auth/csrf.guard';
import { SessionData } from '../auth/session.store';
import { AnalysesService } from './analyses.service';
import { AnalysisAccessGuard, AnalysisRoles } from './analysis-access.guard';
import {
  AnalysisRequestDto,
  ChatRequestDto,
  TriageDto,
} from './analysis.dto';


@Controller('analyses')
@UseGuards(SessionGuard, AnalysisAccessGuard)
export class AnalysesController {
  constructor(
    private readonly svc: AnalysesService,
    private readonly config: ConfigService,
  ) {}


  /** DEV ONLY: Inject a report for local testing. */
  @Post('dev-inject')
  @AnalysisRoles('ADMIN')
  @UseGuards(CsrfGuard)
  @HttpCode(201)
  async devInject(@Req() req: Request, @Body() body: { reportPath: string }) {
    if (this.config.get('DEV_BYPASS_AUTH') !== 'true') {
      throw new ForbiddenException('Not in dev mode');
    }

    const id = await this.svc.devInject(body.reportPath, this.session(req).userId);

    return {
      analysisId: id,
    };
  }


  private session(req: Request): SessionData {
    return (
      req as unknown as {
        session: SessionData;
      }
    ).session;
  }


  /** POST /v1/analyses — pre-validate + start (202). Repo scoped to session. */
  @Post()
  @AnalysisRoles('ADMIN', 'REVIEWER')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(202)
  create(
    @Req() req: Request,
    @Body() body: AnalysisRequestDto,
  ) {
    return this.svc.create(
      this.session(req),
      body,
    );
  }


  /** GET /v1/analyses/:id — 분석 상세 조회. */
  @Get(':id')
  @UseGuards(SessionGuard)
  get(
    @Param('id') id: string,
  ) {
    return this.svc.getDetail(id);
  }


  /** GET /v1/analyses/:id/stream — SSE: stage, log, warning, evidence, done, error. */
  @Sse(':id/stream')
  @UseGuards(SessionGuard)
  stream(
    @Param('id') id: string,
  ): Observable<MessageEvent> {
    return this.svc.stream(id);
  }


  /** GET /v1/analyses/:id/findings — threat list (3.4). */
  @Get(':id/findings')
  @UseGuards(SessionGuard)
  listFindings(
    @Param('id') id: string,
    @Query('tier') tier?: string,
  ) {
    return this.svc.listFindings(
      id,
      tier,
    );
  }


  /** GET /v1/analyses/:id/findings/:fid/evidence — evidence card (3.5). */
  @Get(':id/findings/:fid/evidence')
  @UseGuards(SessionGuard)
  evidence(
    @Param('id') id: string,
    @Param('fid') fid: string,
  ) {
    return this.svc.getEvidence(
      id,
      fid,
    );
  }


  /** GET /v1/analyses/:id/unused-permissions — mode-gated (3.7). */
  @Get(':id/unused-permissions')
  @UseGuards(SessionGuard)
  unused(
    @Param('id') id: string,
  ) {
    return this.svc.getUnusedPermissions(id);
  }


  /** GET /v1/analyses/:id/graph — SPG graph (3.6). */
  @Get(':id/graph')
  @UseGuards(SessionGuard)
  graph(
    @Param('id') id: string,
  ) {
    return this.svc.getGraph(id);
  }


  /** GET /v1/analyses/:id/chokepoints — 최고 레버리지 차단 지점 랭킹(D-20). */
  @Get(':id/chokepoints')
  @UseGuards(SessionGuard)
  chokepoints(
    @Param('id') id: string,
  ) {
    return this.svc.listChokepoints(id);
  }


  /** GET /v1/analyses/:id/manifest — 수집 매니페스트(3.9). */
  @Get(':id/manifest')
  @UseGuards(SessionGuard)
  manifest(
    @Param('id') id: string,
  ) {
    return this.svc.getManifest(id);
  }


  /** GET /v1/analyses/:id/reports/isms-p — ISMS-P 보고서(101개 통제항목). 404/409. */
  @Get(':id/reports/isms-p')
  @UseGuards(SessionGuard)
  ismsPReport(
    @Param('id') id: string,
  ) {
    return this.svc.getIsmsPReport(id);
  }


  /**
   * POST /v1/analyses/:id/chat
   * 현재 분석 결과를 기반으로 대화형 RAG 질의를 수행한다.
   *
   * ⚠ `ValidationPipe({ whitelist: true })` 는 DTO 에 없는 필드를 제거한다.
   * 그래서 **body 를 통째로 서비스에 넘긴다** — 필드를 여기서 하나씩 골라
   * 전달하면 DTO 에 필드를 추가해도 서비스까지 도달하지 못한다. v1 에서
   * 대화 이력이 사라진 원인이 정확히 이 두 단계(DTO 누락 + 수동 전달)였다.
   */
  @Post(':id/chat')
  @UseGuards(
    SessionGuard,
    CsrfGuard,
  )
  @HttpCode(200)
  chat(
    @Req() req: Request,
    @Param('id') id: string,
    @Body() body: ChatRequestDto,
  ) {
    return this.svc.getChatResponse(
      id,
      body,
      this.session(req)?.userId ?? '',
    );
  }


  /**
   * POST /v1/analyses/:id/chat/stream — 같은 질의를 SSE 로 흘린다.
   *
   * `@Sse()` 는 GET 전용이라 질문 본문을 실을 수 없다. 그래서 POST 로 받아
   * `text/event-stream` 을 직접 쓴다. 이벤트: resolved · tool_start ·
   * deterministic · claim · done · error. **최종 결과는 `done` 하나로
   * 완결되므로** 중간 이벤트를 놓쳐도 답은 온전하다.
   */
  @Post(':id/chat/stream')
  @UseGuards(
    SessionGuard,
    CsrfGuard,
  )
  chatStream(
    @Req() req: Request,
    @Res() res: Response,
    @Param('id') id: string,
    @Body() body: ChatRequestDto,
  ): void {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    // nginx 등 버퍼링 프록시가 SSE 를 모아두면 스트리밍이 무의미해진다.
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const subscription = this.svc
      .chatStream(id, body, this.session(req)?.userId ?? '')
      .subscribe({
        next: (event) => {
          res.write(`event: ${String(event.type)}\n`);
          res.write(`data: ${JSON.stringify(event.data)}\n\n`);
        },
        error: (error: unknown) => {
          res.write('event: error\n');
          res.write(
            `data: ${JSON.stringify({
              code: 'CHAT_FAILED',
              detail: String(error).slice(0, 300),
            })}\n\n`,
          );
          res.end();
        },
        complete: () => res.end(),
      });

    // 사용자가 패널을 닫으면 구독을 끊는다. 워커 요청 자체는 타임아웃이
    // 회수하므로 여기서 프로세스를 건드릴 필요는 없다.
    req.on('close', () => subscription.unsubscribe());
  }


  /** DELETE /v1/analyses/:id — 진행 중 분석 취소(3.3). */
  @Delete(':id')
  @AnalysisRoles('ADMIN', 'REVIEWER')
  @UseGuards(
    SessionGuard,
    CsrfGuard,
  )
  cancel(
    @Param('id') id: string,
  ) {
    return this.svc.cancel(id);
  }


  /** PATCH /v1/analyses/:id/findings/:fid/triage — 트리아지(3.4). */
  @Patch(':id/findings/:fid/triage')
  @AnalysisRoles('ADMIN', 'REVIEWER')
  @UseGuards(
    SessionGuard,
    CsrfGuard,
  )
  triage(
    @Param('id') id: string,
    @Param('fid') fid: string,
    @Body() body: TriageDto,
  ) {
    return this.svc.updateTriage(
      id,
      fid,
      body.triage,
    );
  }
}
