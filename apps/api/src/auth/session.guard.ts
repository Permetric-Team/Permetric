import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Inject,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { SESSION_STORE, SessionStore } from './session.store';
import { IS_PUBLIC_KEY } from '../common/decorators/public.decorator';

@Injectable()
export class SessionGuard implements CanActivate {
  constructor(
    @Inject(SESSION_STORE) private readonly sessionStore: SessionStore,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) return true;

    const request = context.switchToHttp().getRequest();
    const sessionId = request.cookies?.sid;
    if (!sessionId) {
      throw new UnauthorizedException({
        code: 'UNAUTHENTICATED',
        detail: 'No session cookie',
      });
    }

    const session = await this.sessionStore.get(sessionId);
    if (!session) {
      throw new UnauthorizedException({
        code: 'UNAUTHENTICATED',
        detail: 'Session expired or invalid',
      });
    }

    // Attach session to request for downstream use
    request.session = session;
    request.sessionId = sessionId;
    return true;
  }
}
