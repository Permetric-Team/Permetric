import {
  ExceptionFilter,
  Catch,
  ArgumentsHost,
  HttpException,
} from '@nestjs/common';
import { randomUUID } from 'crypto';
import { Response } from 'express';

@Catch(HttpException)
export class HttpExceptionFilter implements ExceptionFilter {
  catch(exception: HttpException, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const status = exception.getStatus();
    const exceptionResponse = exception.getResponse() as Record<string, unknown>;

    const code =
      (exceptionResponse.code as string) ||
      (typeof exceptionResponse === 'string' ? 'INTERNAL' : 'INTERNAL');
    const detail =
      (exceptionResponse.detail as string) ||
      (exceptionResponse.message as string) ||
      exception.message;

    const requestId = `req_${randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const body = {
      type: `https://errors.iac-sec.example/${code.toLowerCase().replace(/_/g, '-')}`,
      title: exception.message,
      status,
      code,
      detail,
      requestId,
    };

    response.header('X-Request-Id', requestId);
    response.status(status).json(body);
  }
}
