import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AuthModule } from './auth/auth.module';
import { UsersModule } from './users/users.module';
import { RepositoriesModule } from './repositories/repositories.module';
import { AnalysesModule } from './analyses/analyses.module';
import { CloudTrailModule } from './cloudtrail/cloudtrail.module';

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true }),
    AuthModule,
    UsersModule,
    RepositoriesModule,
    AnalysesModule,
    CloudTrailModule,
  ],
})
export class AppModule {}
