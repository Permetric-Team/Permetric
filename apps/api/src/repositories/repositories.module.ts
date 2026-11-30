import { Module } from '@nestjs/common';
import { RepositoriesController } from './repositories.controller';
import { RepositoriesService } from './repositories.service';
import { GithubModule } from '../github/github.module';
import { AuthModule } from '../auth/auth.module';
import { AnalysesModule } from '../analyses/analyses.module';

@Module({
  // 레포 목록이 "이 레포 분석한 적 있나" 를 답하려면 저장된 분석을 봐야
  // 한다 — 예전에는 보지 않아서 실제 레포가 늘 "미분석" 으로 떴다.
  //
  // `AnalysisStore` 를 여기서 새로 provide 하지 않고 `AnalysesModule` 이
  // 내보낸 것을 쓴다. SQLite 핸들을 프로세스 안에서 하나만 유지하기 위해서다.
  imports: [GithubModule, AuthModule, AnalysesModule],
  controllers: [RepositoriesController],
  providers: [RepositoriesService],
})
export class RepositoriesModule {}
