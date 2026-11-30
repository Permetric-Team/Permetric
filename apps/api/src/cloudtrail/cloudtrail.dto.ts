import {
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Max,
  Min,
} from 'class-validator';

export class CloudTrailConsentDto {
  @IsBoolean()
  purposeAcknowledged!: boolean;

  @IsIn(['IMMEDIATE_PURGE', 'DAYS_7', 'DAYS_30'])
  retention!: string;

  @IsBoolean()
  maskAccountId!: boolean;
}

export class UploadIntentDto {
  @IsString()
  consentId!: string;

  @IsString()
  fileName!: string;

  @IsString()
  contentType!: string;

  @IsInt()
  @Min(1)
  @Max(524288000)
  sizeBytes!: number;

  @IsOptional()
  @IsIn(['CLOUDTRAIL', 'ACCESS_ADVISOR', 'ACCESS_ANALYZER'])
  source?: string;
}
