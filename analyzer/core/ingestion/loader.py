"""수집 계층 — Terraform(.tf)에서 IAM 리소스를 추출·정규화.

수집 정책(D-14): *.tf/*.tfvars만, tfstate 제외, 시크릿 무보존(마스킹).
정책 문서는 heredoc JSON / 인라인 JSON 문자열을 파싱한다(jsonencode·policy_document는 확장 지점).
결정론: 파일 순서·문장 순서를 정렬해 동일 입력→동일 출력.

수집 매니페스트(3.9)는 계약 ManifestResponse 형태로 산출한다:
detectedRoots·analyzedRoot·filesRead·filesSkipped·unresolvedRefs·secretsFlagged·unsupportedDetected.
"""
from __future__ import annotations

import ast
import json
import os
import re

import hcl2

from ..model import IamEntity, PolicyDoc, Statement

ALLOW_EXT = (".tf",)
EXCLUDE = ("tfstate",)

# 순회에서 제외(레포 잡음). .terraform는 프로바이더 캐시로 별도 기록.
_PRUNE_DIRS = {".git", "node_modules", ".idea", ".vscode"}
_LOCK_NAME = ".terraform.lock.hcl"

# 시크릿 스캐너 — 값은 절대 원문 보존하지 않고 마스킹만 기록.
_AKIA = re.compile(r"AKIA[0-9A-Z]{16}")
_ASSIGN = re.compile(
    r'(?i)([a-z0-9_-]*(?:aws_secret_access_key|secret_access_key|secret_key'
    r'|password|passwd|api_key|apikey|access_token|private_key|client_secret))'
    r'\s*[:=]\s*"([^"$][^"]*)"'
)
# 시크릿 키워드(변수/블록 이름 포함) — fail-closed 마스킹의 컨텍스트 트리거.
_SECRET_KW = re.compile(
    r'(?i)(secret|password|passwd|api[_-]?key|apikey|access[_-]?token'
    r'|private[_-]?key|client_secret|credential)'
)
# `= "값"` / `: "값"` 형태의 따옴표 값(리소스명 등 비대입 문자열은 제외).
_QUOTED_ASSIGN = re.compile(r'([:=]\s*)"([^"$][^"]*)"')
# 리소스 선언부 라인 탐지 — 소스 위치(파일:라인) 매핑용.
_DECL = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"')

# AWS 관리형 정책 KB(버전 핀) — 부착 ARN을 '실제 부여 액션'으로 해석해 미해결→판정 대상으로.
# soundness(FP=0): 각 항목은 해당 관리형 정책이 '실제로' 부여하는 액션의 정확한(또는 안전한 하위) 집합이다.
#   · Action 와일드카드(service:*)는 규칙 카탈로그의 해당 서비스 액션을 모두 포괄 → 탐지 완전성 유지.
#   · 알 수 없는 관리형 정책은 여기 없으므로 기존대로 '미해결'로 정직하게 노출(FN=0).
# 값은 정책 JSON Statement 목록(문자열 정책과 동일 경로로 정규화된다).
_AWS_MANAGED: dict[str, list[dict]] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/IAMFullAccess": [
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/PowerUserAccess": [
        # Allow with NotAction(iam/organizations/account) → 엔진이 미결 요소로 POTENTIAL 처리(정직 노출).
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonS3FullAccess": [
        {"Effect": "Allow", "Action": ["s3:*", "s3-object-lambda:*"], "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonEC2FullAccess": [
        {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AWSLambda_FullAccess": [
        {"Effect": "Allow", "Action": "lambda:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess": [
        {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonRDSFullAccess": [
        {"Effect": "Allow", "Action": "rds:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonSNSFullAccess": [
        {"Effect": "Allow", "Action": "sns:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonSQSFullAccess": [
        {"Effect": "Allow", "Action": "sqs:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/CloudWatchFullAccess": [
        {"Effect": "Allow", "Action": ["cloudwatch:*", "logs:*"], "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonRoute53FullAccess": [
        {"Effect": "Allow", "Action": "route53:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/SecretsManagerReadWrite": [
        {"Effect": "Allow", "Action": "secretsmanager:*", "Resource": "*"},
    ],
    "arn:aws:iam::aws:policy/AmazonECS_FullAccess": [
        {"Effect": "Allow", "Action": "ecs:*", "Resource": "*"},
    ],
}


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _norm_policy(raw: str | dict, source: str) -> PolicyDoc:
    """정책 JSON(문자열/딕셔너리) → 정규화된 PolicyDoc."""
    doc = PolicyDoc(source=source)
    data = None
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str):
        s = raw.strip()
        # heredoc 잔여 마커 제거 방어
        try:
            data = json.loads(s)
        except Exception:
            doc.raw_ok = False
            return doc
    if not isinstance(data, dict):
        doc.raw_ok = False
        return doc
    stmts = _as_list(data.get("Statement"))
    for st in stmts:
        if not isinstance(st, dict):
            continue
        not_action = "NotAction" in st
        not_resource = "NotResource" in st
        actions = tuple(sorted(str(a) for a in _as_list(st.get("Action") or st.get("NotAction"))))
        resources = tuple(sorted(str(r) for r in _as_list(st.get("Resource") or st.get("NotResource"))))
        principals: list[str] = []
        service_principals: list[str] = []
        not_principal = "NotPrincipal" in st
        pr = st.get("Principal") or st.get("NotPrincipal")
        if isinstance(pr, str):
            principals = [pr]
            if pr == "*":
                service_principals = [pr]
        elif isinstance(pr, dict):
            for v in pr.values():
                principals.extend(_as_list(v))
            service_principals = _as_list(pr.get("Service"))
        doc.statements.append(
            Statement(
                effect=str(st.get("Effect", "Allow")),
                actions=actions,
                resources=resources,
                principals=tuple(sorted(str(p) for p in principals)),
                has_condition="Condition" in st,
                not_action=not_action,
                not_principal=not_principal,
                not_resource=not_resource,
                sid=str(st.get("Sid", "")),
                service_principals=tuple(sorted(str(p) for p in service_principals)),
            )
        )
    return doc


def _rel(root: str, path: str) -> str:
    r = os.path.relpath(path, root)
    return "." if r == "." else r.replace(os.sep, "/")


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def _mask(kind: str, value: str) -> str:
    """시크릿 마스킹 — 원문은 절대 저장하지 않는다."""
    if kind == "aws_access_key_id":
        return "AKIA****REDACTED"
    head = value[:2] if len(value) >= 2 else ""
    return f"{head}****REDACTED"


def _redact_line(line: str, force: bool = False) -> str:
    """한 줄에서 시크릿 흔적을 마스킹 — 코드뷰에 원문 시크릿을 남기지 않는다.

    fail-closed: 라인(또는 감싼 블록)이 시크릿 키워드를 포함하면, 키 이름이
    'default'/'value' 처럼 무해해 보여도 그 줄의 모든 대입 값(= "...")을 마스킹한다.
    """
    line = _AKIA.sub("AKIA****REDACTED", line)
    line = _ASSIGN.sub(
        lambda m: m.group(0).replace(m.group(2), _mask(m.group(1).lower(), m.group(2))),
        line,
    )
    if force or _SECRET_KW.search(line):
        line = _QUOTED_ASSIGN.sub(lambda m: m.group(1) + '"****REDACTED"', line)
    return line


def _secret_block_lines(lines: list[str]) -> set[int]:
    """시크릿 키워드로 명명된 블록(variable "db_password" {...} 등) 내부의 0-based 라인 집합.

    여러 줄에 걸친 시크릿 변수 블록이 인접 리소스의 스니펫 창에 새어도 마스킹되도록.
    한 줄당 중괄호 증감으로 단순 추적(일반적 Terraform 서식 기준, fail-closed).
    """
    out: set[int] = set()
    total_depth = 0
    opened_at: list[int] = []  # 시크릿 블록이 열린 시점의 깊이
    for i, ln in enumerate(lines):
        if opened_at:
            out.add(i)
        if "{" in ln and _SECRET_KW.search(ln):
            opened_at.append(total_depth)
            out.add(i)
        total_depth += ln.count("{") - ln.count("}")
        while opened_at and total_depth <= opened_at[-1]:
            opened_at.pop()
    return out


def _decl_lines(text: str) -> dict:
    """(rtype, rname) → (시작라인 1-based, 마스킹된 선언부 스니펫[{line,text}])."""
    out: dict = {}
    lines = text.splitlines()
    secret_lines = _secret_block_lines(lines)
    for i, ln in enumerate(lines):
        m = _DECL.match(ln)
        if not m:
            continue
        snippet = [
            {"line": j + 1, "text": _redact_line(lines[j], force=j in secret_lines)}
            for j in range(i, min(i + 3, len(lines)))
        ]
        out[(m.group(1), m.group(2))] = (i + 1, snippet)
    return out


def _scan_secrets(text: str, relp: str) -> list[dict]:
    """읽은 파일에서 하드코딩 시크릿 흔적을 마스킹해 플래그(D-14 시크릿 무보존)."""
    lines = text.splitlines()
    secret_lines = _secret_block_lines(lines)
    seen: set = set()
    out: list[dict] = []

    def _add(i, kind, value):
        key = (relp, i, kind)
        if key not in seen:
            seen.add(key)
            out.append({"path": relp, "line": i, "kind": kind, "value": value})

    for idx, line in enumerate(lines):
        i = idx + 1
        for _ in _AKIA.finditer(line):
            _add(i, "aws_access_key_id", "AKIA****REDACTED")
        for m in _ASSIGN.finditer(line):
            kind = m.group(1).lower()
            _add(i, kind, _mask(kind, m.group(2)))
        # fail-closed: 시크릿 블록 내부거나 키워드 포함 라인의 대입 값도 플래그(마스킹).
        if idx in secret_lines or _SECRET_KW.search(line):
            for _m in _QUOTED_ASSIGN.finditer(line):
                _add(i, "secret_value", "****REDACTED")
    return out


def _scan_unsupported(text: str) -> set[str]:
    """정적 스캔으로만 잡는 미지원 구문(실제 해소는 _resolve_policy_raw가 담당).

    jsonencode()·aws_iam_policy_document 는 리터럴이면 해소되므로 여기서 뭉뚱그려
    표시하지 않는다(해소 실패 시에만 _resolve_policy_raw가 구체 사유로 기록).
    리소스 수준 dynamic 블록은 여전히 미지원 → 표시.
    """
    found: set[str] = set()
    if re.search(r'dynamic\s+"', text):
        found.add("dynamic 블록")
    return found


def _has_unresolved(obj) -> bool:
    """평가된 정책 구조 안에 미해결 보간(${...})·동적 요소가 남아있는지."""
    if isinstance(obj, str):
        return "${" in obj
    if isinstance(obj, (list, tuple)):
        return any(_has_unresolved(x) for x in obj)
    if isinstance(obj, dict):
        return any(_has_unresolved(k) or _has_unresolved(v) for k, v in obj.items())
    return False


def _doc_to_policy(blocks) -> dict | None:
    """aws_iam_policy_document 의 statement 블록 → 정책 JSON dict. 미해결이면 None."""
    stmts: list[dict] = []
    for b in _as_list(blocks):
        if not isinstance(b, dict):
            return None
        st: dict = {"Effect": b.get("effect", "Allow")}
        if "actions" in b:
            st["Action"] = b["actions"]
        if "not_actions" in b:
            st["NotAction"] = b["not_actions"]
        if "resources" in b:
            st["Resource"] = b["resources"]
        if "not_resources" in b:
            st["NotResource"] = b["not_resources"]
        for field, key in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            typed: dict[str, list] = {}
            for p in _as_list(b.get(field)):
                if isinstance(p, dict):
                    typed.setdefault(str(p.get("type", "AWS")), []).extend(_as_list(p.get("identifiers")))
            if typed:
                st[key] = typed
        if "condition" in b and b.get("condition"):
            # 조건 존재만 표시 → 엔진이 has_condition=True로 보수적(POTENTIAL) 판정.
            st["Condition"] = {"_exists": "_"}
        stmts.append(st)
    policy = {"Version": "2012-10-17", "Statement": stmts}
    return None if _has_unresolved(policy) else policy


_JUDGED_FIELDS = ("Effect", "Action", "NotAction", "Condition")


def _unresolved_in_judged_fields(policy: dict) -> bool:
    """판정에 쓰이는 필드(Effect/Action/NotAction/Condition)·구조 자체에 미해결 보간이 있는가.

    Resource/Principal 의 참조식(ARN)은 문자열로 두어도 판정이 추측이 되지 않지만,
    Action 등이 변수이면 무엇을 허용하는지 알 수 없으므로 평가하지 않는다(soundness).
    """
    if _has_unresolved(policy.get("Version")):
        return True
    stmts = policy.get("Statement")
    if isinstance(stmts, str):
        return True
    for st in _as_list(stmts):
        if not isinstance(st, dict):
            return True
        if any("${" in str(k) for k in st.keys()):
            return True
        for k in _JUDGED_FIELDS:
            if k in st and _has_unresolved(st[k]):
                return True
    return False


_JSONENCODE_RE = re.compile(r'^\$\{jsonencode\((.*)\)\}$', re.DOTALL)
_DOCREF_RE = re.compile(r'^\$\{data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json\}$')


def _resolve_policy_raw(raw, doc_index: dict, unsupported: set[str]):
    """정책 값 표현식을 실제 dict로 해소. 리터럴만 평가하고, 변수·동적이면 None+사유 기록.

    · heredoc/인라인 JSON 문자열 → 그대로 반환(_norm_policy의 기존 경로).
    · ${jsonencode(<리터럴>)} → 평가한 dict. 변수/for 포함 시 None.
    · ${data.aws_iam_policy_document.<name>.json} → doc_index 조회.
    · 그 외 ${...} 보간 → None(동적 표현식).
    """
    if not isinstance(raw, str):
        return raw
    s = raw.strip()
    m = _JSONENCODE_RE.match(s)
    if m:
        try:
            val = ast.literal_eval(m.group(1))
        except Exception:  # noqa: BLE001
            unsupported.add("jsonencode() 정책 본문(파싱 실패)")
            return None
        if not isinstance(val, dict) or _unresolved_in_judged_fields(val):
            # Effect/Action/NotAction/Condition 에 변수·동적 요소가 있으면 판정 불가 → 추측 금지.
            unsupported.add("jsonencode() 정책 본문(변수·동적 요소)")
            return None
        if _has_unresolved(val):
            # Resource/Principal 의 "${aws_s3_bucket.b.arn}" 같은 참조식은 heredoc 경로와 동일하게
            # 문자열 그대로 둔다 — 정책 통째 누락(미탐) 방지. 판정 필드는 위에서 이미 검사했다.
            unsupported.add("jsonencode() 정책의 Resource/Principal 에 참조식 포함(문자열로 유지)")
        return val
    m = _DOCREF_RE.match(s)
    if m:
        doc = doc_index.get(m.group(1))
        if doc is None:
            unsupported.add("aws_iam_policy_document 데이터소스(변수·동적 요소)")
            return None
        return doc
    if s.startswith("${") and s.endswith("}"):
        unsupported.add("동적 정책 표현식")
        return None
    return raw


def _is_unresolved_ref(ref: str) -> bool:
    """로컬 리소스로 해석되지 않는 참조(변수·모듈·미지원 AWS 관리형 정책 등)."""
    if not ref:
        return False
    if ref.startswith(("var.", "data.", "local.", "module.")):
        return True
    if ref.startswith("arn:aws:iam::aws:policy/"):
        # KB에 있는 관리형 정책은 해석됨 → 미해결 아님.
        return ref not in _AWS_MANAGED
    return False


def _managed_policy_entities(entities: list[IamEntity]) -> list[IamEntity]:
    """부착(attachment)이 참조하는 '알려진' AWS 관리형 정책을 합성 policy 엔티티로 생성.

    엔진의 attachment 해소(policy_stmts[meta_policy])가 그대로 동작하도록,
    엔티티 name을 관리형 ARN과 동일하게 둔다. ARN당 1개만 생성(결정론).
    """
    referenced: set[str] = set()
    for e in entities:
        if e.kind == "attachment":
            pol = str(getattr(e, "meta_policy", ""))
            if pol in _AWS_MANAGED:
                referenced.add(pol)
    out: list[IamEntity] = []
    for arn in sorted(referenced):
        doc = _norm_policy({"Version": "2012-10-17", "Statement": _AWS_MANAGED[arn]},
                           f"managed:{arn}")
        ent = IamEntity(kind="policy", name=arn, logical=arn.split("/")[-1], file="(aws-managed)")
        ent.inline_policies.append(doc)
        out.append(ent)
    return out


def load_repo(root: str) -> tuple[list[IamEntity], dict]:
    """레포 → (IAM 엔티티 목록, 수집 매니페스트). 결정론적으로 정렬.

    매니페스트는 계약 ManifestResponse 형태로 산출한다.
    """
    entities: list[IamEntity] = []
    files_read: list[dict] = []
    files_skipped: list[dict] = []
    secrets: list[dict] = []
    unsupported: set[str] = set()
    detected_roots: set[str] = set()
    # 정책 표현식 해소용: aws_iam_policy_document 인덱스(name→dict|None)와 추출 대기열.
    doc_index: dict[str, dict | None] = {}
    pending: list[tuple] = []

    for dirpath, dirs, files in os.walk(root):
        # 프로바이더 캐시는 기록만 하고 하강하지 않음, 잡음 디렉터리는 순회 제외.
        for d in list(dirs):
            if d == ".terraform":
                files_skipped.append(
                    {"path": _rel(root, os.path.join(dirpath, d)), "reason": "PROVIDER_CACHE"}
                )
                dirs.remove(d)
            elif d in _PRUNE_DIRS:
                dirs.remove(d)

        for fn in sorted(files):
            full = os.path.join(dirpath, fn)
            relp = _rel(root, full)
            low = fn.lower()

            if os.path.islink(full):
                files_skipped.append({"path": relp, "reason": "SYMLINK"})
                continue
            if any(x in low for x in EXCLUDE):
                files_skipped.append({"path": relp, "reason": "STATE_EXCLUDED"})
                continue
            if low.endswith(".tf.json"):
                files_skipped.append({"path": relp, "reason": "NON_IAC"})
                unsupported.add("*.tf.json (미지원 포맷)")
                continue
            if fn == _LOCK_NAME:
                files_read.append({"path": relp, "type": "lock", "bytes": _size(full)})
                continue
            if low.endswith(".tfvars"):
                text = _read_text(full)
                if text is None:
                    files_skipped.append({"path": relp, "reason": "NON_IAC"})
                    continue
                files_read.append(
                    {"path": relp, "type": "tfvars", "bytes": len(text.encode("utf-8"))}
                )
                secrets.extend(_scan_secrets(text, relp))
                continue
            if not low.endswith(ALLOW_EXT):
                # IaC 무관 파일은 잡음이므로 기록하지 않는다.
                continue

            # .tf 파일 — 스캔용 텍스트 읽기 + hcl2 파싱(파싱은 검증된 load(fp) 경로 사용).
            text = _read_text(full)
            if text is None:
                files_skipped.append({"path": relp, "reason": "NON_IAC"})
                continue
            files_read.append({"path": relp, "type": "tf", "bytes": len(text.encode("utf-8"))})
            detected_roots.add(_rel(root, dirpath))
            secrets.extend(_scan_secrets(text, relp))
            unsupported.update(_scan_unsupported(text))
            try:
                with open(full, encoding="utf-8") as f:
                    data = hcl2.load(f)
            except Exception as e:  # noqa: BLE001
                unsupported.add(f"HCL 파싱 실패: {relp} ({type(e).__name__})")
                continue
            # aws_iam_policy_document 데이터소스 수집(다른 파일의 리소스가 참조할 수 있으므로 먼저 모음).
            for dblock in data.get("data", []):
                for dtype, dbodies in dblock.items():
                    if dtype != "aws_iam_policy_document":
                        continue
                    for dname, dbody in dbodies.items():
                        doc_index[dname] = _doc_to_policy(dbody.get("statement"))

            decl = _decl_lines(text)
            for block in data.get("resource", []):
                for rtype, bodies in block.items():
                    for rname, body in bodies.items():
                        line, snippet = decl.get((rtype, rname), (0, []))
                        pending.append((rtype, rname, body, relp, line, snippet))

    # 2단계: 정책 표현식 해소(jsonencode 리터럴·policy_document 참조) 후 추출.
    for (rtype, rname, body, relp, line, snippet) in pending:
        _extract(rtype, rname, body, relp, entities, line, snippet,
                 doc_index=doc_index, unsupported=unsupported)

    # 알려진 AWS 관리형 정책을 합성 엔티티로 주입(부착 참조 해소).
    entities.extend(_managed_policy_entities(entities))

    # 결정론 정렬
    entities.sort(key=lambda e: (e.kind, e.name))

    # 미해석 참조 집계(완전성 신호).
    unresolved = 0
    for e in entities:
        for attr in ("meta_owner", "meta_policy"):
            ref = getattr(e, attr, "")
            if _is_unresolved_ref(str(ref)):
                unresolved += 1

    manifest = {
        "detectedRoots": sorted(detected_roots) or ["."],
        "analyzedRoot": ".",
        "filesRead": sorted(files_read, key=lambda x: x["path"]),
        "filesSkipped": sorted(files_skipped, key=lambda x: (x["path"], x["reason"])),
        "unresolvedRefs": unresolved,
        "secretsFlagged": sorted(secrets, key=lambda x: (x["path"], x["line"], x["kind"])),
        "unsupportedDetected": sorted(unsupported),
        # 내부 소비자용 요약(계약 외 필드).
        "counts": _counts(entities),
    }
    return entities, manifest


def _extract(
    rtype: str, rname: str, body: dict, rel: str, out: list[IamEntity],
    line: int = 0, snippet: list | None = None,
    doc_index: dict | None = None, unsupported: set[str] | None = None,
) -> None:
    addr = f"{rtype}.{rname}"
    snippet = snippet or []
    doc_index = doc_index if doc_index is not None else {}
    unsupported = unsupported if unsupported is not None else set()

    def _pol(raw, source):
        # jsonencode 리터럴·policy_document 참조를 먼저 해소한 뒤 정규화.
        return _norm_policy(_resolve_policy_raw(raw, doc_index, unsupported), source)

    ent: IamEntity | None = None
    if rtype == "aws_iam_role":
        ent = IamEntity(kind="role", name=addr, logical=str(body.get("name", rname)), file=rel)
        arp = body.get("assume_role_policy")
        if arp is not None:
            ent.assume_role = _pol(arp, f"{addr}.assume_role_policy")
        # 인라인 정책 블록: aws_iam_role { inline_policy { policy = ... } } (0..N개).
        for ip in _as_list(body.get("inline_policy")):
            if isinstance(ip, dict) and ip.get("policy") is not None:
                pol = _pol(ip.get("policy"), f"{addr}.inline_policy")
                pe = IamEntity(kind="policy",
                               name=f"{addr}.inline_policy.{ip.get('name', '_')}", file=rel)
                pe.inline_policies.append(pol)
                pe.meta_owner = addr   # type: ignore[attr-defined]
                pe.line = line
                pe.source_snippet = snippet
                out.append(pe)
        # 인라인 관리형 부착: aws_iam_role { managed_policy_arns = [...] }.
        for arn in _as_list(body.get("managed_policy_arns")):
            a = IamEntity(kind="attachment", name=f"{addr}.managed_policy_arns.{_ref(arn)}", file=rel)
            a.meta_owner = addr           # type: ignore[attr-defined]
            a.meta_policy = _ref(arn)     # type: ignore[attr-defined]
            a.line = line
            a.source_snippet = snippet
            out.append(a)
    elif rtype == "aws_iam_user":
        ent = IamEntity(kind="user", name=addr, logical=str(body.get("name", rname)), file=rel)
    elif rtype == "aws_iam_group":
        ent = IamEntity(kind="group", name=addr, logical=str(body.get("name", rname)), file=rel)
    elif rtype in ("aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        owner = body.get("role") or body.get("user") or body.get("group") or ""
        pol = _pol(body.get("policy", ""), f"{addr}.policy")
        ent = IamEntity(kind="policy", name=addr, logical=str(body.get("name", rname)), file=rel)
        ent.inline_policies.append(pol)
        ent.meta_owner = _ref(owner)  # type: ignore[attr-defined]
    elif rtype == "aws_iam_policy":
        pol = _pol(body.get("policy", ""), f"{addr}.policy")
        ent = IamEntity(kind="policy", name=addr, logical=str(body.get("name", rname)), file=rel)
        ent.inline_policies.append(pol)
    elif rtype in ("aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment",
                   "aws_iam_group_policy_attachment"):
        owner = body.get("role") or body.get("user") or body.get("group") or ""
        polref = _ref(body.get("policy_arn", ""))
        ent = IamEntity(kind="attachment", name=addr, file=rel)
        ent.meta_owner = _ref(owner)   # type: ignore[attr-defined]
        ent.meta_policy = polref       # type: ignore[attr-defined]
    elif rtype == "aws_iam_policy_attachment":
        # 복수 부착: 하나의 정책을 여러 role/user/group에 부착 → 멤버별 attachment 엔티티.
        polref = _ref(body.get("policy_arn", ""))
        members = ([_ref(x) for x in _as_list(body.get("roles"))]
                   + [_ref(x) for x in _as_list(body.get("users"))]
                   + [_ref(x) for x in _as_list(body.get("groups"))])
        for m in members:
            a = IamEntity(kind="attachment", name=f"{addr}->{m}", file=rel)
            a.meta_owner = m         # type: ignore[attr-defined]
            a.meta_policy = polref   # type: ignore[attr-defined]
            a.line = line
            a.source_snippet = snippet
            out.append(a)
        return
    elif rtype == "aws_iam_user_group_membership":
        # 유저 → 소속 그룹(권한이 그룹을 통해 흐름).
        ent = IamEntity(kind="membership", name=addr, file=rel)
        ent.meta_user = _ref(body.get("user", ""))                              # type: ignore[attr-defined]
        ent.meta_groups = [_ref(g) for g in _as_list(body.get("groups"))]       # type: ignore[attr-defined]
    elif rtype == "aws_iam_group_membership":
        # 그룹 → 소속 유저들.
        ent = IamEntity(kind="membership", name=addr, file=rel)
        ent.meta_group = _ref(body.get("group", ""))                            # type: ignore[attr-defined]
        ent.meta_users = [_ref(u) for u in _as_list(body.get("users"))]         # type: ignore[attr-defined]
    elif rtype == "aws_s3_bucket_policy":
        pol = _pol(body.get("policy", ""), f"{addr}.policy")
        ent = IamEntity(kind="s3_bucket_policy", name=addr, logical=_ref(str(body.get("bucket", rname))), file=rel)
        ent.inline_policies.append(pol)
    if ent is not None:
        ent.line = line
        ent.source_snippet = snippet
        out.append(ent)


def _ref(v) -> str:
    """${aws_iam_role.app.id} → aws_iam_role.app 로 축약."""
    s = str(v)
    if s.startswith("${") and s.endswith("}"):
        s = s[2:-1]
    parts = s.split(".")
    if len(parts) >= 2 and parts[0].startswith("aws_"):
        return ".".join(parts[:2])
    return s


def _counts(entities: list[IamEntity]) -> dict:
    c: dict[str, int] = {}
    for e in entities:
        c[e.kind] = c.get(e.kind, 0) + 1
    return dict(sorted(c.items()))
