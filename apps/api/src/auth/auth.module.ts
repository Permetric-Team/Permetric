import { Module } from '@nestjs/common';
import { GithubModule } from '../github/github.module';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { MemorySessionStore } from './memory-session.store';
import { SESSION_STORE } from './session.store';
import { SessionGuard } from './session.guard';
import { CsrfGuard } from './csrf.guard';

@Module({
  imports: [GithubModule],
  controllers: [AuthController],
  providers: [
    AuthService,
    { provide: SESSION_STORE, useClass: MemorySessionStore },
    SessionGuard,
    CsrfGuard,
  ],
  exports: [AuthService, SESSION_STORE, SessionGuard, CsrfGuard],
})
export class AuthModule {}
