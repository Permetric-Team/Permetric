import {
  CanActivate,
  ExecutionContext,
  Injectable,
  ForbiddenException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../common/decorators/public.decorator';

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) return true;

    const request = context.switchToHttp().getRequest();

    // CSRF only required for state-changing (non-GET) requests
    if (request.method === 'GET') return true;

    const session = request.session;
    const headerToken = request.headers['x-csrf-token'];

    if (!session || !headerToken || headerToken !== session.csrfToken) {
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        detail: 'Invalid CSRF token',
      });
    }
    return true;
  }
}
