# Permetric 배포 — 시연영상용 AWS 구성

Terraform 으로 두 사이트를 올린다.

| 사이트 | 구성 | 도메인 |
|---|---|---|
| **Permetric** (분석 플랫폼) | EC2 + Nginx + Let's Encrypt | 유료 도메인 |
| **Flowdesk** (시나리오용 가상 SaaS) | S3 + CloudFront + ACM | 무료 도메인 |

---

## 왜 이 구조인가

**API 앞에 ALB·CloudFront 를 두지 않는다.**
분석 진행률과 채팅 답변이 SSE(`text/event-stream`)로 흐른다. 이 앞단들은 기본적으로
응답을 버퍼링하므로, 이벤트가 모였다 한꺼번에 도착한다 — 화면에서는 **진행바가 멈춘
것처럼** 보인다. Nginx 에서 `proxy_buffering off` 로 직접 종단한다.

**EC2 한 대에 Node + Python 을 같이 둔다.**
API 가 분석 엔진을 `spawn('python3.11', ...)` 으로 실행하고, RAG 워커도 상주시킨다.
컨테이너를 쪼개면 프로세스 간 통신을 새로 설계해야 하는데 시연 규모에 이득이 없다.

**VPC 를 새로 만들지 않는다.**
기본 VPC 를 쓴다. NAT 게이트웨이 하나가 인스턴스보다 비싸다.

**비밀값은 Terraform 이 관리하지 않는다.**
GitHub App 개인키가 `tfstate` 에 평문으로 남으면 곤란하다. 빈 SSM 파라미터만 만들고
값은 CLI 로 따로 넣는다(3단계). 인스턴스는 부팅 시 IAM 역할로 읽어 `.env` 를 쓴다.

---

## 사전 준비

- AWS 계정 + `aws configure` 완료
- Terraform ≥ 1.6
- 도메인 2개 — 유료 1개(Permetric), 무료 1개(Flowdesk)
- 배포용 SSH 키

```bash
ssh-keygen -t ed25519 -C permetric-deploy -f ~/.ssh/permetric
curl ifconfig.me   # admin_cidr 에 넣을 본인 공인 IP
```

> **무료 한글 도메인 주의** — `flowdesk_domain` 에는 반드시 **퓨니코드**(`xn--...`)로
> 적는다. ACM 이 유니코드 도메인명을 받지 않는다. 변환은 등록기관 화면이나
> `python -c "print('플로우데스크.한국'.encode('idna').decode())"` 로 확인한다.

---

## 1단계 · 입력값 작성

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars
```

`terraform.tfvars` 를 열어 도메인·IP·GitHub App ID 를 채운다.
**비밀값은 여기 넣지 않는다** — 3단계에서 따로 넣는다.

## 2단계 · 인프라 생성

```bash
terraform init
terraform plan      # 무엇이 만들어지는지 먼저 읽는다
terraform apply
```

끝나면 네임서버가 출력된다. **등록기관 관리화면에 넣는다.**

```bash
terraform output permetric_nameservers
terraform output flowdesk_nameservers
```

> NS 위임 전에는 인증서 발급도, 접속도 되지 않는다. 전파에 보통 10분~수 시간.
> 확인: `dig +short <도메인> NS`

## 3단계 · 비밀값 주입

`tfstate` 를 오염시키지 않으려고 CLI 로 직접 넣는다.

```bash
REGION=ap-northeast-2

aws ssm put-parameter --region $REGION --overwrite --type SecureString \
  --name /permetric/SESSION_SECRET --value "$(openssl rand -hex 32)"

aws ssm put-parameter --region $REGION --overwrite --type SecureString \
  --name /permetric/GITHUB_OAUTH_CLIENT_SECRET --value '<GitHub App 클라이언트 시크릿>'

aws ssm put-parameter --region $REGION --overwrite --type SecureString \
  --name /permetric/GITHUB_APP_PRIVATE_KEY --value "$(cat ~/Downloads/your-github-app-slug.*.private-key.pem)"

aws ssm put-parameter --region $REGION --overwrite --type SecureString \
  --name /permetric/GEMINI_API_KEY --value '<Gemini API 키>'
```

넣은 뒤 인스턴스를 다시 부팅해 `.env` 를 새로 쓰게 한다.

```bash
aws ec2 reboot-instances --region $REGION \
  --instance-ids "$(terraform output -raw permetric_ip >/dev/null; terraform state show aws_instance.permetric | grep -m1 '^\s*id' | awk '{print $3}' | tr -d '"')"
```

## 4단계 · GitHub App 설정 변경

https://github.com/settings/apps → `your-github-app-slug` → General

| 칸 | 값 |
|---|---|
| Homepage URL | `https://<유료도메인>` |
| **Redirect URI 추가** | `https://<유료도메인>/v1/auth/github/callback` |
| Setup URL | `https://<유료도메인>/v1/auth/github/app/callback` |

> **기존 `localhost` Redirect URI 는 지우지 말고 "Add redirect URI" 로 추가**한다.
> 로컬 개발이 계속 되어야 하고, 배포가 틀어졌을 때 되돌아갈 곳이 필요하다.

## 5단계 · 앱 배포

```bash
cd deploy
./deploy.sh                                        # Permetric
FLOWDESK_SRC=<flowdesk 폴더> ./deploy-flowdesk.sh   # Flowdesk
```

`deploy.sh` 는 로컬에서 빌드해 산출물만 올린다. 서버에서 빌드하지 않는 이유는
빌드 실패가 곧 서비스 중단이 되기 때문이다.

마지막에 헬스 체크가 `401` 이면 정상이다(미인증 상태의 기대 응답).

---

## 확인

```bash
curl -I https://<유료도메인>                        # 200 + HTTPS
curl -s -o /dev/null -w '%{http_code}\n' \
     https://<유료도메인>/v1/auth/session           # 401 = 정상
```

브라우저에서 로그인까지 한 번 돌려본다. **주소창에 자물쇠가 떠야 한다** —
`NODE_ENV=production` 에서는 세션 쿠키에 `secure` 플래그가 붙어, HTTPS 가 아니면
로그인이 통째로 되지 않는다.

## 문제 확인

```bash
# 부팅 스크립트 로그
ssh -i ~/.ssh/permetric ec2-user@<IP> 'sudo tail -100 /var/log/permetric-bootstrap.log'

# API 로그
ssh -i ~/.ssh/permetric ec2-user@<IP> 'sudo tail -100 /var/log/permetric-api.log'

# SSH 없이 접속
$(terraform -chdir=terraform output -raw ssm_session_command)

# 인증서 수동 발급(자동 발급이 실패했을 때)
ssh -i ~/.ssh/permetric ec2-user@<IP> \
  'sudo certbot --nginx -d <도메인> --redirect -m <메일> --agree-tos -n'
```

---

## 비용

`t3.medium` 기준 **월 5만원대**. 예산 알림이 80%/100% 에 걸려 있다.

**시연 안 할 땐 인스턴스를 끈다.**

```bash
aws ec2 stop-instances  --instance-ids <ID>   # 과금 중지(EBS·EIP 는 계속)
aws ec2 start-instances --instance-ids <ID>
```

> Elastic IP 는 **인스턴스가 꺼져 있으면 시간당 과금**된다. 몇 주 안 쓸 거면
> `terraform destroy` 가 낫다. 단 그러면 IP 가 바뀌므로 DNS·인증서를 다시 잡아야 한다.

전부 정리:

```bash
terraform destroy
```

---

## 촬영 전 점검

- [ ] `DEV_BYPASS_AUTH=false` — 로그인 화면에 "Dev mode: bypass login" 이 안 보여야 한다
- [ ] 주소창 자물쇠 정상 (경고 없음)
- [ ] 브라우저 북마크바 숨김 (`Ctrl+Shift+B`)
- [ ] 상단바 계정명·레포 owner 노출 확인 → 블라인드 필요 여부 판단
- [ ] 분석 1회 미리 돌려서 캐시 예열 (RAG 응답 지연 측정)
