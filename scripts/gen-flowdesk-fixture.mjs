/**
 * flowdesk-infrastructure 레포의 .tf 파일을 dev 모드 픽스처로 굽는다.
 *
 * 손으로 옮겨 적으면 실제 레포와 어긋난다. 레포가 바뀌면 이 스크립트를 다시 돌린다.
 *   node scripts/gen-flowdesk-fixture.mjs
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SRC = process.argv[2]
  ?? 'C:/Users/user/Desktop/PBL/flowdesk-infrastructure';
const OUT = 'apps/api/src/analyses/dev-fixture-flowdesk.ts';

const files = readdirSync(SRC)
  .filter((f) => f.endsWith('.tf'))
  .sort()
  .map((path) => ({ path, content: readFileSync(join(SRC, path), 'utf-8') }));

if (files.length === 0) throw new Error(`.tf 파일이 없다: ${SRC}`);

// JSON.stringify 로 굽는다 — .tf 안의 `${...}` 가 템플릿 리터럴로 해석되면 안 된다.
const body = files
  .map((f) => `  { path: ${JSON.stringify(f.path)}, content: ${JSON.stringify(f.content)} },`)
  .join('\n');

writeFileSync(OUT, `/**
 * Flowdesk 시연용 Terraform 픽스처 — **자동 생성 파일. 직접 고치지 말 것.**
 *
 * 원본: github.com/flowdesk-infrastructure (\`storage.tf\`, \`iam-*.tf\`)
 * 재생성: node scripts/gen-flowdesk-fixture.mjs
 *
 * dev 모드(DEV_BYPASS_AUTH=true)에서 레포를 클론하는 대신 이 내용을 임시 디렉터리에
 * 풀어 실제 판정 엔진에 넘긴다. 판정·그래프·ISMS-P 는 전부 진짜로 돈다.
 */
export const FLOWDESK_TF: Array<{ path: string; content: string }> = [
${body}
];
`, 'utf-8');

console.log(`${OUT} 생성 — ${files.length}개 파일`);
files.forEach((f) => console.log(`   ${f.path}  ${f.content.length}B`));
