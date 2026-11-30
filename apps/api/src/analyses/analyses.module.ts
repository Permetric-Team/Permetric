import { Module } from '@nestjs/common';
import { AnalysesController } from './analyses.controller';
import { AnalysesService } from './analyses.service';
import { AnalysisAccessGuard } from './analysis-access.guard';
import { AnalysisStore } from './analysis.store';
import { ChatWorkerService } from './chat-worker.service';
import { GithubModule } from '../github/github.module';
import { AuthModule } from '../auth/auth.module';
import { CloudTrailModule } from '../cloudtrail/cloudtrail.module';

@Module({
  imports: [GithubModule, AuthModule, CloudTrailModule],
  controllers: [AnalysesController],
  // ChatWorkerService 는 상주 파이썬 워커를 들고 있는 싱글턴이다. 프로세스는
  // 첫 채팅 요청에서 뜨고(지연 기동) onModuleDestroy 에서 정리된다.
  providers: [AnalysesService, AnalysisStore, ChatWorkerService, AnalysisAccessGuard],
  // `AnalysisStore` 는 레포 목록(`RepositoriesModule`)도 읽는다. 목록이
  // "이 레포 분석한 적 있나" 를 답하려면 저장된 분석을 봐야 하기 때문이다.
  // 여기서 내보내 **SQLite 핸들을 프로세스 안에 하나만** 유지한다.
  exports: [AnalysesService, ChatWorkerService, AnalysisStore],
})
export class AnalysesModule {}
