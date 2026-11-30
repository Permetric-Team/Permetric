import { Controller, Get, Query, Param, Req, UseGuards } from '@nestjs/common';
import { Request } from 'express';
import { SessionGuard } from '../auth/session.guard';
import { RepositoriesService } from './repositories.service';
import { SessionData } from '../auth/session.store';

@Controller('repositories')
@UseGuards(SessionGuard)
export class RepositoriesController {
  constructor(private readonly repos: RepositoriesService) {}

  private session(req: Request): SessionData {
    return (req as unknown as { session: SessionData }).session;
  }

  private sid(req: Request): string {
    return (req as unknown as { sessionId: string }).sessionId;
  }

  /** GET /v1/repositories — the SESSION user's installed repos only. */
  @Get()
  list(
    @Req() req: Request,
    @Query('sort') sort?: string,
    @Query('q') q?: string,
  ) {
    return this.repos.list(this.session(req), this.sid(req), {
      sort: sort === 'name' ? 'name' : 'updatedAt',
      q,
    });
  }

  @Get(':id/branches')
  branches(@Req() req: Request, @Param('id') id: string) {
    return this.repos.branches(this.session(req), this.sid(req), id);
  }

  @Get(':id/iac-roots')
  iacRoots(@Req() req: Request, @Param('id') id: string) {
    return this.repos.iacRoots(this.session(req), this.sid(req), id);
  }
}
