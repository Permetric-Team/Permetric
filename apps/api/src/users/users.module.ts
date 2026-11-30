import { Module } from '@nestjs/common';
import { UsersController } from './users.controller';
import { AuthModule } from '../auth/auth.module';
import { AnalysesModule } from '../analyses/analyses.module';

@Module({
  imports: [AuthModule, AnalysesModule],
  controllers: [UsersController],
})
export class UsersModule {}
