import {
  CanActivate, ExecutionContext, ForbiddenException, Injectable,
  SetMetadata, UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AnalysesService } from './analyses.service';
import { SessionData } from '../auth/session.store';

const ROLE_KEY = 'analysis:roles';
export const AnalysisRoles = (...roles: SessionData['role'][]) =>
  SetMetadata(ROLE_KEY, roles);

/** Runs after SessionGuard, including before an SSE response sends headers. */
@Injectable()
export class AnalysisAccessGuard implements CanActivate {
  constructor(
    private readonly analyses: AnalysesService,
    private readonly reflector: Reflector,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest();
    const session = req.session as SessionData | undefined;
    if (!session) throw new UnauthorizedException();
    const roles = this.reflector.getAllAndOverride<SessionData['role'][]>(ROLE_KEY, [
      context.getHandler(), context.getClass(),
    ]);
    if (roles && !roles.includes(session.role)) {
      throw new ForbiddenException({ code: 'FORBIDDEN', detail: '이 역할에는 변경 권한이 없습니다.' });
    }
    if (req.params?.id) this.analyses.assertAccess(req.params.id, session.userId);
    return true;
  }
}
