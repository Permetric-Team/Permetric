import {
  Inject,
  Injectable,
  ForbiddenException,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { randomBytes } from 'crypto';
import { SessionData } from '../auth/session.store';
import {
  STORAGE_PROVIDER,
  StorageProvider,
} from './storage.provider';
import { CloudTrailConsentDto, UploadIntentDto } from './cloudtrail.dto';
import { parseCloudTrail } from './cloudtrail.parser';
import {
  parseAccessAdvisor,
  parseAccessAnalyzer,
  UsageEvidence,
  UsageSource,
} from './usage-sources';

type UploadStatus =
  | 'AWAITING_UPLOAD'
  | 'VALIDATING'
  | 'PARSING'
  | 'PARSED'
  | 'REJECTED';

interface ConsentRecord {
  consentId: string;
  userId: string;
  repoId: string;
  retention: string;
  maskAccountId: boolean;
  grantedAt: string;
  expiresAt: string;
}

interface UploadRecord {
  uploadId: string;
  userId: string;
  repoId: string;
  consentId: string;
  fileName: string;
  sizeBytes: number;
  contentType: string;
  retention: string;
  maskAccountId: boolean;
  status: UploadStatus;
  createdAt: string;
  retentionExpiresAt: string | null;
  rejectReason: string | null;
  recordCount: number | null;
  token: string;
  source: UsageSource;
  usage: UsageEvidence | null;
}

@Injectable()
export class CloudTrailService {
  private consents = new Map<string, ConsentRecord>();
  private uploads = new Map<string, UploadRecord>();
  private tokenToUpload = new Map<string, string>();

  constructor(
    @Inject(STORAGE_PROVIDER) private readonly storage: StorageProvider,
  ) {}

  createConsent(session: SessionData, repoId: string, dto: CloudTrailConsentDto) {
    if (!dto.purposeAcknowledged) {
      throw new UnprocessableEntityException({
        code: 'CONSENT_REQUIRED',
        detail: 'purposeAcknowledged must be true',
      });
    }
    const now = Date.now();
    const rec: ConsentRecord = {
      consentId: 'cst_' + randomBytes(8).toString('hex'),
      userId: session.userId,
      repoId,
      retention: dto.retention,
      maskAccountId: dto.maskAccountId,
      grantedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 60 * 60 * 1000).toISOString(),
    };
    this.consents.set(rec.consentId, rec);
    return {
      consentId: rec.consentId,
      grantedAt: rec.grantedAt,
      expiresAt: rec.expiresAt,
    };
  }

  async createUploadIntent(
    session: SessionData,
    repoId: string,
    dto: UploadIntentDto,
  ) {
    const consent = this.consents.get(dto.consentId);
    if (!consent || consent.userId !== session.userId || consent.repoId !== repoId) {
      throw new ForbiddenException({
        code: 'CONSENT_REQUIRED',
        detail: 'Valid CloudTrail consent required before upload',
      });
    }
    if (!/\.json(\.gz)?$/i.test(dto.fileName)) {
      throw new UnprocessableEntityException({
        code: 'UNSUPPORTED_FORMAT',
        detail: '허용 확장자: .json, .json.gz',
      });
    }
    const uploadId = 'upl_' + randomBytes(10).toString('hex');
    const presigned = await this.storage.createUpload(uploadId, dto.contentType);
    const token = presigned.presignedUrl.split('/').pop() as string;
    const rec: UploadRecord = {
      uploadId,
      userId: session.userId,
      repoId,
      consentId: consent.consentId,
      fileName: dto.fileName,
      sizeBytes: dto.sizeBytes,
      contentType: dto.contentType,
      retention: consent.retention,
      maskAccountId: consent.maskAccountId,
      status: 'AWAITING_UPLOAD',
      createdAt: new Date().toISOString(),
      retentionExpiresAt: null,
      rejectReason: null,
      recordCount: null,
      token,
      source: (dto.source as UsageSource) || 'CLOUDTRAIL',
      usage: null,
    };
    this.uploads.set(uploadId, rec);
    this.tokenToUpload.set(token, uploadId);
    return {
      uploadId,
      status: rec.status,
      presignedUrl: presigned.presignedUrl,
      expiresIn: presigned.expiresIn,
    };
  }

  /** Local dev receiver — the presigned URL points here (see LocalStorageProvider). */
  async receiveLocalUpload(token: string, data: Buffer): Promise<void> {
    const uploadId = this.tokenToUpload.get(token);
    if (!uploadId) {
      throw new NotFoundException({ code: 'UPLOAD_NOT_FOUND', detail: 'invalid token' });
    }
    await this.storage.putByToken(token, data);
  }

  async completeUpload(session: SessionData, repoId: string, uploadId: string) {
    const rec = this.own(session, repoId, uploadId);
    rec.status = 'VALIDATING';
    const raw = await this.storage.read(uploadId);
    if (!raw) {
      rec.status = 'REJECTED';
      rec.rejectReason = '업로드된 객체를 찾을 수 없습니다.';
      return this.detail(rec);
    }
    rec.status = 'PARSING';
    try {
      const parse =
        rec.source === 'ACCESS_ADVISOR'
          ? parseAccessAdvisor
          : rec.source === 'ACCESS_ANALYZER'
            ? parseAccessAnalyzer
            : parseCloudTrail;
      const usage = parse(raw, { maskAccountId: rec.maskAccountId });
      rec.usage = usage;
      rec.recordCount = usage.recordCount;
      rec.status = 'PARSED';
      const ms =
        rec.retention === 'DAYS_7'
          ? 7 * 864e5
          : rec.retention === 'DAYS_30'
            ? 30 * 864e5
            : 0;
      if (rec.retention === 'IMMEDIATE_PURGE') {
        await this.storage.purge(uploadId); // keep only derived usage
        rec.retentionExpiresAt = null;
      } else {
        rec.retentionExpiresAt = new Date(Date.now() + ms).toISOString();
      }
    } catch (e) {
      rec.status = 'REJECTED';
      rec.rejectReason =
        'CloudTrail 파싱 실패: ' + String((e as Error)?.message || e).slice(0, 160);
    }
    return this.detail(rec);
  }

  getUpload(session: SessionData, repoId: string, uploadId: string) {
    return this.detail(this.own(session, repoId, uploadId));
  }

  async deleteUpload(session: SessionData, repoId: string, uploadId: string) {
    const rec = this.own(session, repoId, uploadId);
    await this.storage.purge(uploadId);
    rec.usage = null;
    this.tokenToUpload.delete(rec.token);
    this.uploads.delete(uploadId);
  }

  /** For the analyses pipeline: normalized usage of a PARSED upload owned by user. */
  getUsageForAnalysis(userId: string, uploadId: string): UsageEvidence | null {
    const rec = this.uploads.get(uploadId);
    if (!rec || rec.userId !== userId) return null;
    if (rec.status !== 'PARSED') return null;
    return rec.usage;
  }

  private own(session: SessionData, repoId: string, uploadId: string): UploadRecord {
    const rec = this.uploads.get(uploadId);
    if (!rec || rec.userId !== session.userId || rec.repoId !== repoId) {
      throw new NotFoundException({
        code: 'UPLOAD_NOT_FOUND',
        detail: '업로드를 찾을 수 없습니다.',
      });
    }
    return rec;
  }

  private detail(rec: UploadRecord) {
    return {
      uploadId: rec.uploadId,
      status: rec.status,
      fileName: rec.fileName,
      sizeBytes: rec.sizeBytes,
      createdAt: rec.createdAt,
      retentionExpiresAt: rec.retentionExpiresAt,
      rejectReason: rec.rejectReason,
      recordCount: rec.recordCount,
    };
  }
}
