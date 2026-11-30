import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Post,
  Put,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Request } from 'express';
import { SessionGuard } from '../auth/session.guard';
import { CsrfGuard } from '../auth/csrf.guard';
import { Public } from '../common/decorators/public.decorator';
import { SessionData } from '../auth/session.store';
import { CloudTrailService } from './cloudtrail.service';
import { CloudTrailConsentDto, UploadIntentDto } from './cloudtrail.dto';

@Controller('repositories/:id/cloudtrail')
export class CloudTrailController {
  constructor(private readonly svc: CloudTrailService) {}

  private session(req: Request): SessionData {
    return (req as unknown as { session: SessionData }).session;
  }

  @Post('consent')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(201)
  consent(
    @Req() req: Request,
    @Param('id') id: string,
    @Body() dto: CloudTrailConsentDto,
  ) {
    return this.svc.createConsent(this.session(req), id, dto);
  }

  @Post('uploads')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(201)
  createIntent(
    @Req() req: Request,
    @Param('id') id: string,
    @Body() dto: UploadIntentDto,
  ) {
    return this.svc.createUploadIntent(this.session(req), id, dto);
  }

  @Post('uploads/:uploadId/complete')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(202)
  complete(
    @Req() req: Request,
    @Param('id') id: string,
    @Param('uploadId') uploadId: string,
  ) {
    return this.svc.completeUpload(this.session(req), id, uploadId);
  }

  @Get('uploads/:uploadId')
  @UseGuards(SessionGuard)
  get(
    @Req() req: Request,
    @Param('id') id: string,
    @Param('uploadId') uploadId: string,
  ) {
    return this.svc.getUpload(this.session(req), id, uploadId);
  }

  @Delete('uploads/:uploadId')
  @UseGuards(SessionGuard, CsrfGuard)
  @HttpCode(204)
  remove(
    @Req() req: Request,
    @Param('id') id: string,
    @Param('uploadId') uploadId: string,
  ) {
    return this.svc.deleteUpload(this.session(req), id, uploadId);
  }
}

/** Dev-only receiver that the local presigned URL targets. Simulates S3 PUT. */
@Controller('cloudtrail')
export class CloudTrailLocalController {
  constructor(private readonly svc: CloudTrailService) {}

  @Put('_local-upload/:token')
  @Public()
  @HttpCode(200)
  async localUpload(@Param('token') token: string, @Req() req: Request) {
    const data = await this.readRaw(req);
    await this.svc.receiveLocalUpload(token, data);
    return { ok: true, bytes: data.length };
  }

  private readRaw(req: Request): Promise<Buffer> {
    return new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }
}
