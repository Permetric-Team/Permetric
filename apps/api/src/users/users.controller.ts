import {
  Controller,
  Get,
  Delete,
  HttpCode,
  UseGuards,
  Req,
  Res,
  Inject,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { SessionGuard } from '../auth/session.guard';
import { CsrfGuard } from '../auth/csrf.guard';
import { SESSION_STORE, SessionStore, SessionData } from '../auth/session.store';
import { AnalysesService } from '../analyses/analyses.service';

@Controller('users')
@UseGuards(SessionGuard)
export class UsersController {
  constructor(
    @Inject(SESSION_STORE) private readonly sessions: SessionStore,
    private readonly analyses: AnalysesService,
  ) {}

  /** GET /v1/users/me — Profile, GitHub connection status, role */
  @Get('me')
  getMe(@Req() req: Request) {
    const session = (req as unknown as { session: SessionData }).session;
    return {
      id: session.userId,
      githubLogin: session.githubLogin,
      name: session.name,
      email: session.email,
      role: session.role,
      github: session.github,
      createdAt: new Date(session.createdAt).toISOString(),
    };
  }

  /**
   * DELETE /v1/users/me — 회원탈퇴(3-3).
   * 사용자의 분석 이력을 파기하고 세션을 무효화한다. GitHub App 설치 해제는
   * 사용자가 직접 수행(우리가 강제 불가) — 안내는 클라이언트가 담당.
   */
  @Delete('me')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(204)
  async deleteMe(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const session = (req as unknown as { session: SessionData }).session;
    this.analyses.purgeUser(session.userId);
    await this.sessions.deleteByUser(session.userId);
    res.clearCookie('sid', { path: '/' });
  }
}
