import { Injectable } from '@nestjs/common';
import { mkdir, writeFile, readFile, rm } from 'fs/promises';
import { existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';

export const STORAGE_PROVIDER = Symbol('STORAGE_PROVIDER');

export interface PresignedUpload {
  presignedUrl: string;
  expiresIn: number;
}

/**
 * Storage abstraction for CloudTrail raw logs. Prod swaps to real S3 presigned;
 * the local dev provider points the "presigned URL" at the BFF's own receiver so
 * the 3-step upload contract works end-to-end without AWS.
 */
export interface StorageProvider {
  createUpload(uploadId: string, contentType: string): Promise<PresignedUpload>;
  putByToken(token: string, data: Buffer): Promise<void>;
  read(uploadId: string): Promise<Buffer | null>;
  purge(uploadId: string): Promise<void>;
}

@Injectable()
export class LocalStorageProvider implements StorageProvider {
  private readonly dir = join(tmpdir(), 'iacsec-ct-raw');
  private readonly tokens = new Map<string, string>(); // token -> uploadId
  private readonly ttl = 900;

  private base(): string {
    return process.env.API_PUBLIC_URL || ''; // '' → 상대경로(/v1/...) → dev 프록시로 CORS 회피
  }

  async createUpload(uploadId: string): Promise<PresignedUpload> {
    const token = randomBytes(24).toString('hex');
    this.tokens.set(token, uploadId);
    return {
      presignedUrl: `${this.base()}/v1/cloudtrail/_local-upload/${token}`,
      expiresIn: this.ttl,
    };
  }

  async putByToken(token: string, data: Buffer): Promise<void> {
    const uploadId = this.tokens.get(token);
    if (!uploadId) throw new Error('invalid or expired upload token');
    await mkdir(this.dir, { recursive: true });
    await writeFile(join(this.dir, uploadId), data);
  }

  async read(uploadId: string): Promise<Buffer | null> {
    const p = join(this.dir, uploadId);
    if (!existsSync(p)) return null;
    return readFile(p);
  }

  async purge(uploadId: string): Promise<void> {
    const p = join(this.dir, uploadId);
    if (existsSync(p)) await rm(p, { force: true });
  }
}
