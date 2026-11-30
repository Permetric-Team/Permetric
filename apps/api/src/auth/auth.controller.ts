import {
  Controller,
  Get,
  Post,
  Query,
  Req,
  Res,
  HttpCode,
  UseGuards,
  ForbiddenException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Request, Response } from 'express';
import { AuthService } from './auth.service';
import { GithubService } from '../github/github.service';
import { SessionGuard } from './session.guard';
import { CsrfGuard } from './csrf.guard';
import { Public } from '../common/decorators/public.decorator';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly config: ConfigService,
    private readonly github: GithubService,
  ) {}

  private get clientUrl(): string {
    return this.config.get('CLIENT_URL') || 'http://localhost:5173';
  }

  /** GET /v1/auth/github — Start OAuth flow, redirect to GitHub */
  @Get('github')
  @Public()
  githubLogin(@Res() res: Response) {
    const { url, state } = this.authService.getGitHubAuthUrl();
    res.cookie('oauth_state', state, {
      httpOnly: true,
      secure: this.config.get('NODE_ENV') === 'production',
      sameSite: 'lax',
      maxAge: 600_000, // 10 minutes
    });
    res.redirect(302, url);
  }

  /** GET /v1/auth/github/callback — Exchange code, create session, redirect */
  @Get('github/callback')
  @Public()
  async githubCallback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const storedState = req.cookies?.oauth_state;
    if (!storedState || storedState !== state) {
      return res.redirect(
        302,
        `${this.clientUrl}/auth/return?error=state_mismatch`,
      );
    }
    res.clearCookie('oauth_state');

    try {
      const { sessionId, session } = await this.authService.handleCallback(
        code,
      );
      res.cookie('sid', sessionId, {
        httpOnly: true,
        secure: this.config.get('NODE_ENV') === 'production',
        sameSite: 'lax',
        path: '/',
        maxAge: session.expiresAt - Date.now(),
      });
      res.redirect(302, `${this.clientUrl}/auth/return`);
    } catch {
      res.redirect(302, `${this.clientUrl}/auth/return?error=auth_failed`);
    }
  }

  /** GET /v1/auth/dev — Dev-only: bypass OAuth, create session directly */
  @Get('dev')
  @Public()
  async devLogin(@Res() res: Response) {
    if (this.config.get('DEV_BYPASS_AUTH') !== 'true') {
      throw new ForbiddenException({
        code: 'FORBIDDEN',
        detail: 'Dev bypass not enabled',
      });
    }
    const { sessionId, session } = await this.authService.createDevSession();
    res.cookie('sid', sessionId, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: session.expiresAt - Date.now(),
    });
    res.redirect(302, `${this.clientUrl}/auth/return`);
  }

  /** GET /v1/auth/github/app/install — Redirect logged-in user to install the App on THEIR account */
  @Get('github/app/install')
  @UseGuards(SessionGuard)
  appInstall(@Res() res: Response) {
    res.redirect(302, this.github.getInstallUrl());
  }

  /** GET /v1/auth/github/app/callback — GitHub returns here; attach installationId to THIS session */
  @Get('github/app/callback')
  @Public()
  async appCallback(
    @Query('installation_id') installationId: string,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const sessionId = req.cookies?.sid;
    if (sessionId && installationId) {
      await this.authService.setInstallation(
        sessionId,
        parseInt(installationId, 10),
      );
    }
    res.redirect(302, `${this.clientUrl}/auth/return`);
  }

  /** GET /v1/auth/session — SPA bootstrap: returns user + CSRF token */
  @Get('session')
  @UseGuards(SessionGuard)
  getSession(@Req() req: Request) {
    const session = (req as any).session;
    return {
      user: {
        id: session.userId,
        githubLogin: session.githubLogin,
        name: session.name,
        email: session.email,
        role: session.role,
        github: session.github,
        createdAt: new Date(session.createdAt).toISOString(),
      },
      csrfToken: session.csrfToken,
      expiresIn: Math.floor((session.expiresAt - Date.now()) / 1000),
    };
  }

  /** POST /v1/auth/logout — Invalidate session, clear cookie */
  @Post('logout')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(204)
  async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const sessionId = req.cookies?.sid;
    if (sessionId) {
      await this.authService.deleteSession(sessionId);
    }
    res.clearCookie('sid', { path: '/' });
  }
}
