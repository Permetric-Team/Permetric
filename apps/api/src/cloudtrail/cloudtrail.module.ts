import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { CloudTrailService } from './cloudtrail.service';
import {
  CloudTrailController,
  CloudTrailLocalController,
} from './cloudtrail.controller';
import { STORAGE_PROVIDER, LocalStorageProvider } from './storage.provider';

@Module({
  imports: [AuthModule],
  controllers: [CloudTrailController, CloudTrailLocalController],
  providers: [
    CloudTrailService,
    { provide: STORAGE_PROVIDER, useClass: LocalStorageProvider },
  ],
  exports: [CloudTrailService],
})
export class CloudTrailModule {}
