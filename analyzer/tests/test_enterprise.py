"""엔터프라이즈 검증 스위트 — 건전성·완전성·결정론·보안 불변식·엣지케이스·D-27.

test_engine.py(핵심 판정)와 별개로, 팀 인수인계 전 '되는가'를 넘어 '깨지지 않는가'를 본다.
실행: cd iacsec && python -m pytest analyzer/tests -q
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys

import pytest

from analyzer.core.engine import analyze
from analyzer.core.ingestion.loader import load_repo
from analyzer.evidence.attach import attach_evidence
from analyzer.evidence.usage import compute_unused, usage_manifest
from analyzer.report import to_dict, to_json
from analyzer.verify import verify_findings

HERE = os.path.dirname(__file__)
ANALYZER_DIR = os.path.abspath(os.path.join(HERE, ".."))
REPOS = os.path.join(HERE, "..", "..", "test-repos")
CORE_DIR = os.path.join(ANALYZER_DIR, "core")


def _all_repos():
    return [
        n for n in sorted(os.listdir(REPOS))
        if os.path.isdir(os.path.join(REPOS, n))
    ]


def _write(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(tmp_path)


# ══════════════════════════════════════════════════════════════════
# 1. 결정론 — 엔터프라이즈 강도(N회 반복, 바이트 동일)
# ══════════════════════════════════════════════════════════════════
def test_determinism_five_runs_all_repos():
    for name in _all_repos():
        outs = {to_json(analyze(os.path.join(REPOS, name), name)) for _ in range(5)}
        assert len(outs) == 1, f"{name}: 5회 실행이 바이트 동일하지 않음(결정론 위반)"


def test_verify_deterministic():
    """독립 검증(D-24)도 결정론이어야 — 동일 findings→동일 verification."""
    for name in _all_repos():
        d = to_dict(analyze(os.path.join(REPOS, name), name))
        a = verify_findings([dict(f) for f in d["findings"]], d["inventory"])
        b = verify_findings([dict(f) for f in d["findings"]], d["inventory"])
        assert a == b, f"{name}: 독립 검증이 비결정론적"


# ══════════════════════════════════════════════════════════════════
# 2. 보안 불변식 — 소스 레벨 정적 검사(AST)
# ══════════════════════════════════════════════════════════════════
def _core_py_files():
    for dp, _, fs in os.walk(CORE_DIR):
        if "__pycache__" in dp:
            continue
        for f in fs:
            if f.endswith(".py"):
                yield os.path.join(dp, f)


def test_core_has_no_nondeterministic_sources():
    """판정 코어(core/*)에 random/현재시각 호출이 없어야(재현성 근간)."""
    banned_mod = {"random", "secrets", "uuid"}
    offenders = []
    for path in _core_py_files():
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name.split(".")[0] in banned_mod:
                        offenders.append(f"{path}: import {a.name}")
            if isinstance(node, ast.ImportFrom):
                if (node.module or "").split(".")[0] in banned_mod:
                    offenders.append(f"{path}: from {node.module}")
            # datetime.now / time.time / random.* 호출 탐지
            if isinstance(node, ast.Attribute) and node.attr in ("now", "utcnow", "today"):
                offenders.append(f"{path}: *.{node.attr}() 호출")
    assert not offenders, "코어에 비결정론 요소 발견:\n" + "\n".join(offenders)


def test_core_does_not_import_evidence():
    """판정면(core)은 근거면(evidence)을 import하지 않는다(2-plane 분리)."""
    offenders = []
    for path in _core_py_files():
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
        for node in ast.walk(tree):
            mod = None
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
            elif isinstance(node, ast.Import):
                mod = ",".join(a.name for a in node.names)
            if mod and "evidence" in mod:
                offenders.append(f"{path}: {mod}")
    assert not offenders, "코어가 evidence를 import함(경계 위반):\n" + "\n".join(offenders)


# ══════════════════════════════════════════════════════════════════
# 3. D-14 시크릿 무보존 — 원문이 어떤 출력에도 남지 않는다
# ══════════════════════════════════════════════════════════════════
SECRET_TF = '''
resource "aws_iam_user" "u" { name = "svc" }
variable "db_password" { default = "SuperSecretP@ssw0rd123" }
resource "aws_iam_access_key" "k" {
  user = aws_iam_user.u.name
}
locals {
  hardcoded_key = "AKIAIOSFODNN7EXAMPLE"
  api_key       = "sk_live_51H8xYzREALSECRETVALUE00"
}
'''


def test_secrets_never_appear_raw(tmp_path):
    root = _write(tmp_path, "main.tf", SECRET_TF)
    _, manifest = load_repo(root)
    report_json = to_json(analyze(root, "sec"))
    blob = json.dumps(manifest, ensure_ascii=False) + report_json
    # 원문 시크릿 값이 출력 어디에도 없어야
    for raw in ("SuperSecretP@ssw0rd123", "AKIAIOSFODNN7EXAMPLE",
                "sk_live_51H8xYzREALSECRETVALUE00"):
        assert raw not in blob, f"시크릿 원문 노출: {raw}"
    # 대신 마스킹 흔적이 있어야(스캔이 동작했음)
    assert manifest["secretsFlagged"], "시크릿 스캐너가 아무것도 못 잡음"
    for s in manifest["secretsFlagged"]:
        assert "REDACTED" in s["value"], "마스킹되지 않은 시크릿 값"


def test_source_snippet_is_masked(tmp_path):
    """코드뷰 스니펫에도 원문 시크릿이 없어야(마스킹된 라인만)."""
    root = _write(tmp_path, "main.tf", SECRET_TF)
    entities, _ = load_repo(root)
    for e in entities:
        for sn in getattr(e, "source_snippet", []) or []:
            assert "AKIAIOSFODNN7EXAMPLE" not in sn["text"]
            assert "SuperSecretP@ssw0rd123" not in sn["text"]


# ══════════════════════════════════════════════════════════════════
# 4. 수집(loader) 엣지케이스 — 크래시 없이 정직하게 처리
# ══════════════════════════════════════════════════════════════════
def test_empty_repo(tmp_path):
    entities, manifest = load_repo(str(tmp_path))
    assert entities == []
    assert manifest["filesRead"] == []
    assert manifest["unresolvedRefs"] == 0


def test_no_iac_files(tmp_path):
    (tmp_path / "readme.md").write_text("# hi", encoding="utf-8")
    (tmp_path / "app.py").write_text("print(1)", encoding="utf-8")
    entities, manifest = load_repo(str(tmp_path))
    assert entities == []


def test_broken_hcl_surfaced_not_crash(tmp_path):
    root = _write(tmp_path, "bad.tf", 'resource "aws_iam_role" "x" { name = ')
    entities, manifest = load_repo(root)  # 크래시 없어야
    assert any("HCL 파싱 실패" in u for u in manifest["unsupportedDetected"])


def test_tfstate_excluded(tmp_path):
    (tmp_path / "terraform.tfstate").write_text('{"secret":"x"}', encoding="utf-8")
    _, manifest = load_repo(str(tmp_path))
    assert any(s["reason"] == "STATE_EXCLUDED" for s in manifest["filesSkipped"])


def test_tf_json_marked_non_iac(tmp_path):
    (tmp_path / "main.tf.json").write_text('{"resource":{}}', encoding="utf-8")
    _, manifest = load_repo(str(tmp_path))
    assert any(s["reason"] == "NON_IAC" for s in manifest["filesSkipped"])


def test_terraform_cache_not_descended(tmp_path):
    d = tmp_path / ".terraform" / "providers"
    d.mkdir(parents=True)
    (d / "junk.tf").write_text('resource "aws_iam_role" "hidden" {}', encoding="utf-8")
    entities, manifest = load_repo(str(tmp_path))
    assert not any(e.name == "aws_iam_role.hidden" for e in entities)
    assert any(s["reason"] == "PROVIDER_CACHE" for s in manifest["filesSkipped"])


def test_unicode_content_ok(tmp_path):
    tf = '''resource "aws_iam_role_policy" "p" {
  name = "정책-한글-テスト"
  role = aws_iam_role.app.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "*", Resource = "*" }] })
}'''
    root = _write(tmp_path, "main.tf", tf)
    js = to_json(analyze(root, "u"))
    assert "ADMIN-WILDCARD" in js


def test_nested_roots_detected(tmp_path):
    (tmp_path / "envs" / "prod").mkdir(parents=True)
    (tmp_path / "envs" / "prod" / "iam.tf").write_text(
        'resource "aws_iam_user" "a" { name = "a" }', encoding="utf-8")
    (tmp_path / "envs" / "dev").mkdir(parents=True)
    (tmp_path / "envs" / "dev" / "iam.tf").write_text(
        'resource "aws_iam_user" "b" { name = "b" }', encoding="utf-8")
    _, manifest = load_repo(str(tmp_path))
    assert len(manifest["detectedRoots"]) >= 2


# ══════════════════════════════════════════════════════════════════
# 5. D-27 미사용 권한 — 다중소스·전 신호·전 등급·전 우선순위
# ══════════════════════════════════════════════════════════════════
INV = {
    "aws_iam_role.data": {
        "roleName": "data-engineer", "services": ["s3", "iam"],
        "allServices": False, "actions": ["s3:GetObject", "iam:CreateAccessKey"],
        "resources": ["*"],
    },
}
CONFIRMED_FINDING = [{
    "tier": "CONFIRMED", "rule": "CRED-THEFT", "severity": "critical",
    "principal": "aws_iam_role.data", "actions": ["iam:CreateAccessKey"],
}]


def _usage(signal, principals, source="CLOUDTRAIL", as_of="2026-07-10T00:00:00Z"):
    return {"asOf": as_of, "source": source, "signalType": signal,
            "window": {"days": 90}, "gradeVer": "usage-grade/1",
            "principals": principals}


def test_usage_frequency_grades():
    u = _usage("FREQUENCY", {"aws_iam_role.data": {"services": {
        "s3": {"state": "USED", "count": 5},
        "iam": {"state": "USED", "count": 250},
    }}})
    rows = {r["service"]: r for r in compute_unused(INV, u, CONFIRMED_FINDING)}
    assert rows["s3"]["grade"] == "Low"       # <10
    assert rows["iam"]["grade"] == "High"     # >=100
    # iam은 사용 중 + CONFIRMED 위험 → 제거 말고 범위 축소
    assert rows["iam"]["removalPriority"] == "SCOPE_DOWN"


def test_usage_unused_with_risk_is_critical_remove():
    u = _usage("FREQUENCY", {"aws_iam_role.data": {"services": {
        "s3": {"state": "USED", "count": 3},
        "iam": {"state": "UNUSED", "count": 0},
    }}})
    rows = {r["service"]: r for r in compute_unused(INV, u, CONFIRMED_FINDING)}
    # iam 미사용 + CONFIRMED 위험 → 최우선 제거
    assert rows["iam"]["removalPriority"] == "CRITICAL_REMOVE"
    assert rows["iam"]["grade"] == "Unused"
    # s3 사용 중 위험 없음 → 유지
    assert rows["s3"]["removalPriority"] == "KEEP"


def test_usage_recency_grades():
    # RECENCY: as_of 기준 경과일. >180 Low, >30 Medium, 그 외 High
    u = _usage("RECENCY", {"aws_iam_role.data": {"services": {
        "s3": {"state": "USED", "lastUsed": "2026-07-05T00:00:00Z"},   # 5일 전 → High
        "iam": {"state": "USED", "lastUsed": "2025-01-01T00:00:00Z"},  # >180일 → Low
    }}}, source="ACCESS_ADVISOR")
    rows = {r["service"]: r for r in compute_unused(INV, u, CONFIRMED_FINDING)}
    assert rows["s3"]["grade"] == "High"
    assert rows["iam"]["grade"] == "Low"


def test_usage_presence_absent_means_used():
    # PRESENCE(Access Analyzer): 미사용만 나열 → 목록에 없으면 사용 중으로 간주
    u = _usage("PRESENCE", {"aws_iam_role.data": {"services": {
        "iam": {"state": "UNUSED"},   # analyzer가 미사용으로 명시
    }}}, source="ACCESS_ANALYZER")
    rows = {r["service"]: r for r in compute_unused(INV, u, CONFIRMED_FINDING)}
    assert rows["iam"]["state"] == "UNUSED"
    assert rows["s3"]["state"] == "USED"   # 목록에 없음 → 사용 중


def test_usage_match_confidence_name():
    # 정확 주소는 없지만 roleName으로 매칭 → NAME
    u = _usage("FREQUENCY", {"data-engineer": {"services": {
        "s3": {"state": "USED", "count": 1}}}})
    rows = compute_unused(INV, u, [])
    assert rows and all(r["matchConfidence"] == "NAME" for r in rows)


def test_usage_unmatched_principal_skipped():
    u = _usage("FREQUENCY", {"some-other-role": {"services": {
        "s3": {"state": "USED", "count": 1}}}})
    rows = compute_unused(INV, u, [])
    assert rows == []  # 미매칭 주체는 유보(포함하지 않음)
    m = usage_manifest(INV, u)
    assert "aws_iam_role.data" in m["unmatched"]


def test_usage_role_all_unused():
    # Access Analyzer UnusedIAMRole: 역할 전체 미사용
    u = _usage("PRESENCE", {"aws_iam_role.data": {"allUnused": True, "services": {}}},
               source="ACCESS_ANALYZER")
    rows = compute_unused(INV, u, CONFIRMED_FINDING)
    assert rows and all(r["state"] == "UNUSED" for r in rows)


def test_usage_no_usage_returns_empty():
    assert compute_unused(INV, None, []) == []
    assert usage_manifest(INV, None) is None


def test_usage_deterministic_no_now():
    u = _usage("RECENCY", {"aws_iam_role.data": {"services": {
        "s3": {"state": "USED", "lastUsed": "2026-01-01T00:00:00Z"}}}})
    a = json.dumps(compute_unused(INV, u, CONFIRMED_FINDING))
    b = json.dumps(compute_unused(INV, u, CONFIRMED_FINDING))
    assert a == b


def test_usage_sort_priority_order():
    u = _usage("FREQUENCY", {"aws_iam_role.data": {"services": {
        "s3": {"state": "USED", "count": 3},        # KEEP
        "iam": {"state": "UNUSED", "count": 0},     # CRITICAL_REMOVE(위험)
    }}})
    rows = compute_unused(INV, u, CONFIRMED_FINDING)
    # CRITICAL_REMOVE가 KEEP보다 먼저
    prios = [r["removalPriority"] for r in rows]
    assert prios.index("CRITICAL_REMOVE") < prios.index("KEEP")


# ══════════════════════════════════════════════════════════════════
# 6. 계약(openapi) 준수 — 리포트 최상위·finding·graph 형태
# ══════════════════════════════════════════════════════════════════
def test_report_shape_contract():
    d = to_dict(analyze(os.path.join(REPOS, "repo8-multi-escalation"), "r8"))
    for k in ("schema", "stats", "ingestion_manifest", "graph", "findings",
              "verification_summary", "inventory", "unused_permissions"):
        assert k in d, f"리포트 최상위 키 누락: {k}"
    for f in d["findings"]:
        for k in ("id", "rule", "tier", "severity", "principal",
                  "decision_trace", "evidence"):
            assert k in f, f"finding 키 누락: {k}"
        assert f["tier"] in ("CONFIRMED", "POTENTIAL")
    g = d["graph"]
    assert "nodes" in g and "edges" in g
    # 매니페스트 계약 키
    for k in ("detectedRoots", "analyzedRoot", "filesRead", "filesSkipped",
              "unresolvedRefs", "secretsFlagged", "unsupportedDetected"):
        assert k in d["ingestion_manifest"], f"매니페스트 키 누락: {k}"


def test_verification_summary_shape():
    d = to_dict(analyze(os.path.join(REPOS, "repo8-multi-escalation"), "r8"))
    vs = d["verification_summary"]
    for k in ("method", "verified", "disagreements", "unverified"):
        assert k in vs
    assert vs["disagreements"] == 0, "독립 검증 불일치가 있으면 soundness 점검 필요"


# ══════════════════════════════════════════════════════════════════
# 7. CLI(__main__) 스모크 — 종료코드 0 + 유효 JSON
# ══════════════════════════════════════════════════════════════════
def test_cli_runs_and_emits_valid_json():
    repo = os.path.join(REPOS, "repo2-clean")
    proc = subprocess.run(
        [sys.executable, "-m", "analyzer", repo, "--name", "clean"],
        cwd=os.path.join(ANALYZER_DIR, ".."),
        # CLI takes a directory argument and never reads stdin. Inheriting an
        # absent Windows terminal handle can fail before Python even starts.
        stdin=subprocess.DEVNULL,
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"CLI 비정상 종료: {proc.stderr[:300]}"
    d = json.loads(proc.stdout)
    assert d["schema"] == "iacsec.report/v1"


# ══════════════════════════════════════════════════════════════════
# 8. 증거 부착 불변 — 판정 절대 불변(재검증)
# ══════════════════════════════════════════════════════════════════
def test_attach_evidence_is_idempotent_on_judgment():
    for name in _all_repos():
        rep = analyze(os.path.join(REPOS, name), name)
        before = [(f.id, f.tier, f.severity, f.principal) for f in rep.findings]
        attach_evidence(rep)
        attach_evidence(rep)  # 두 번 붙여도
        after = [(f.id, f.tier, f.severity, f.principal) for f in rep.findings]
        assert before == after, f"{name}: 증거 부착이 판정을 바꿈"


# ══════════════════════════════════════════════════════════════════
# 9. 독립 검증(D-24) — 판별력: VERIFIED / DISAGREEMENT / UNVERIFIED 각각 발화
# ══════════════════════════════════════════════════════════════════
def test_verify_confirms_when_premise_holds():
    inv = {"p": {"actions": ["iam:CreateAccessKey"], "resources": ["*"]}}
    finds = [{"rule": "CRED-THEFT", "tier": "CONFIRMED", "principal": "p"}]
    summary = verify_findings(finds, inv)
    assert finds[0]["verification"]["status"] == "VERIFIED"
    assert summary["verified"] == 1 and summary["disagreements"] == 0


def test_verify_flags_disagreement_when_premise_absent():
    """CONFIRMED인데 부여 인벤토리로 전제를 못 세우면 DISAGREEMENT(soundness 경고)."""
    inv = {"p": {"actions": ["s3:GetObject"], "resources": ["*"]}}  # 자격증명 액션 없음
    finds = [{"rule": "CRED-THEFT", "tier": "CONFIRMED", "principal": "p"}]
    summary = verify_findings(finds, inv)
    assert finds[0]["verification"]["status"] == "DISAGREEMENT", \
        "전제 미성립 CONFIRMED를 검사기가 통과시키면 판별력 없음"
    assert summary["disagreements"] == 1


def test_verify_unverified_for_graph_rules():
    inv = {"p": {"actions": ["sts:AssumeRole"], "resources": ["*"]}}
    finds = [{"rule": "REACH-ASSUME-ADMIN", "tier": "CONFIRMED", "principal": "p"}]
    verify_findings(finds, inv)
    assert finds[0]["verification"]["status"] == "UNVERIFIED"
    assert finds[0]["verification"]["method"] == "NONE"


def test_verify_cross_check_path_without_z3(monkeypatch):
    """z3 부재(교차검증) 경로도 동일 결론 — z3는 부가 검증일 뿐."""
    import analyzer.verify as v
    monkeypatch.setattr(v, "_HAS_Z3", False)
    inv = {"p": {"actions": ["iam:CreateAccessKey"], "resources": ["*"]}}
    finds = [{"rule": "CRED-THEFT", "tier": "CONFIRMED", "principal": "p"}]
    summary = v.verify_findings(finds, inv)
    assert summary["method"] == "CROSS_CHECK" and summary["z3"] is False
    assert finds[0]["verification"]["status"] == "VERIFIED"


def test_verify_admin_wildcard_and_potential():
    inv = {"p": {"actions": ["*"], "resources": ["*"]}}
    # CONFIRMED admin → VERIFIED
    f1 = [{"rule": "ADMIN-WILDCARD", "tier": "CONFIRMED", "principal": "p"}]
    verify_findings(f1, inv)
    assert f1[0]["verification"]["status"] == "VERIFIED"
    # 동일 규칙이 POTENTIAL이면 VERIFIED 아님(전제는 서지만 tier가 확정 아님)
    f2 = [{"rule": "ADMIN-WILDCARD", "tier": "POTENTIAL", "principal": "p"}]
    verify_findings(f2, inv)
    assert f2[0]["verification"]["status"] == "UNVERIFIED"


def test_no_disagreements_on_real_repos():
    """실제 레포 전수: 엔진 CONFIRMED가 독립 재도출과 모두 일치(불일치 0)."""
    for name in _all_repos():
        d = to_dict(analyze(os.path.join(REPOS, name), name))
        assert d["verification_summary"]["disagreements"] == 0, \
            f"{name}: 독립 검증 불일치 발생 → 판정 soundness 점검 필요"


# ══════════════════════════════════════════════════════════════════
# 10. 완전성 — 그룹 멤버십·복수 부착(신규 리소스 유형)
# ══════════════════════════════════════════════════════════════════
_ADMIN_JSON = ('jsonencode({ Version = "2012-10-17", Statement = '
               '[{ Effect="Allow", Action="*", Resource="*" }] })')
_TRUST = ('"{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Effect\\":\\"Allow\\",'
          '\\"Principal\\":{\\"Service\\":\\"ec2.amazonaws.com\\"},'
          '\\"Action\\":\\"sts:AssumeRole\\"}]}"')


def test_user_inherits_group_admin(tmp_path):
    tf = f'''
resource "aws_iam_user" "dev" {{ name = "dev" }}
resource "aws_iam_group" "admins" {{ name = "admins" }}
resource "aws_iam_group_policy" "gp" {{
  name = "gp"
  group = aws_iam_group.admins.name
  policy = {_ADMIN_JSON}
}}
resource "aws_iam_user_group_membership" "m" {{
  user   = aws_iam_user.dev.name
  groups = [aws_iam_group.admins.name]
}}
'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "grp")
    assert any(f.principal == "aws_iam_user.dev" and f.rule == "ADMIN-WILDCARD"
               for f in rep.findings), "그룹 멤버 유저가 실효 admin으로 탐지돼야(FN=0)"


def test_group_membership_reverse_direction(tmp_path):
    tf = f'''
resource "aws_iam_user" "u1" {{ name = "u1" }}
resource "aws_iam_group" "g" {{ name = "g" }}
resource "aws_iam_group_policy" "gp" {{
  name = "gp"
  group = aws_iam_group.g.name
  policy = {_ADMIN_JSON}
}}
resource "aws_iam_group_membership" "gm" {{
  name  = "gm"
  group = aws_iam_group.g.name
  users = [aws_iam_user.u1.name]
}}
'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "grp2")
    assert any(f.principal == "aws_iam_user.u1" and f.rule == "ADMIN-WILDCARD"
               for f in rep.findings)


def test_policy_attachment_plural_all_members(tmp_path):
    tf = f'''
resource "aws_iam_role" "r1" {{ name = "r1"
  assume_role_policy = {_TRUST} }}
resource "aws_iam_role" "r2" {{ name = "r2"
  assume_role_policy = {_TRUST} }}
resource "aws_iam_policy_attachment" "multi" {{
  name       = "multi"
  roles      = [aws_iam_role.r1.name, aws_iam_role.r2.name]
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}}
'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "pa")
    admins = {f.principal for f in rep.findings if f.rule == "ADMIN-WILDCARD"}
    assert "aws_iam_role.r1" in admins and "aws_iam_role.r2" in admins, \
        "복수 부착의 모든 멤버가 탐지돼야(FN=0)"


def test_group_managed_attachment(tmp_path):
    tf = f'''
resource "aws_iam_user" "dev" {{ name = "dev" }}
resource "aws_iam_group" "ops" {{ name = "ops" }}
resource "aws_iam_group_policy_attachment" "ga" {{
  group      = aws_iam_group.ops.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}}
resource "aws_iam_user_group_membership" "m" {{
  user   = aws_iam_user.dev.name
  groups = [aws_iam_group.ops.name]
}}
'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "gma")
    assert any(f.principal == "aws_iam_user.dev" and f.rule == "ADMIN-WILDCARD"
               for f in rep.findings), "그룹 관리형 부착 → 멤버 유저까지 전파돼야"


# ══════════════════════════════════════════════════════════════════
# 11. 완전성 — 판정불가 요소는 숨기지 않고 POTENTIAL (분기 커버)
# ══════════════════════════════════════════════════════════════════
def test_not_resource_is_potential(tmp_path):
    # NotResource(여집합)는 정확 판정 불가 → 규칙이 fire해도 POTENTIAL로 강등돼야(FN=0).
    # 리소스 와일드카드가 필요 없는 CRED-THEFT로 검증(NotResource 경로).
    tf = '''resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreateAccessKey","NotResource":"arn:aws:iam::123:user/self"}]}
POLICY
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "nr")
    ct = [f for f in rep.findings if f.rule == "CRED-THEFT"]
    assert ct and all(f.tier == "POTENTIAL" for f in ct), \
        "NotResource는 정확 판정 불가 → POTENTIAL(FN=0)"


def test_conditional_trust_is_potential(tmp_path):
    tf = '''resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"x":"y"}}}]}
TRUST
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "ct")
    trust = [f for f in rep.findings if f.rule == "TRUST-PUBLIC"]
    assert trust and all(f.tier == "POTENTIAL" for f in trust)


def test_conditional_s3_public_is_potential(tmp_path):
    tf = '''resource "aws_s3_bucket_policy" "b" {
  bucket = "my-bucket"
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::my-bucket/*","Condition":{"IpAddress":{"aws:SourceIp":"1.2.3.4/32"}}}]}
POLICY
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "s3c")
    s3 = [f for f in rep.findings if f.rule == "S3-PUBLIC"]
    assert s3 and all(f.tier == "POTENTIAL" for f in s3)


def test_explicit_deny_not_flagged_as_admin(tmp_path):
    """Deny 문장은 Allow가 아니므로 관리자 판정 대상이 아니다(FP=0)."""
    tf = '''resource "aws_iam_role_policy" "p" {
  name = "p"
  role = aws_iam_role.app.id
  policy = <<POLICY
{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}
POLICY
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "deny")
    assert not any(f.rule == "ADMIN-WILDCARD" for f in rep.findings), \
        "Deny * 를 관리자로 오탐하면 안 됨(FP=0)"


# ══════════════════════════════════════════════════════════════════
# 12. 완전성 — role 인라인 정책·인라인 관리형 부착(흔한 패턴)
# ══════════════════════════════════════════════════════════════════
def test_role_inline_policy_block(tmp_path):
    tf = '''resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[]}
TRUST
  inline_policy {
    name   = "admin"
    policy = jsonencode({ Version="2012-10-17", Statement=[{Effect="Allow",Action="*",Resource="*"}] })
  }
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "ip")
    assert any(f.principal == "aws_iam_role.r" and f.rule == "ADMIN-WILDCARD"
               for f in rep.findings), "role의 inline_policy 블록이 평가돼야(FN=0)"


def test_role_managed_policy_arns_inline(tmp_path):
    tf = '''resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = <<TRUST
{"Version":"2012-10-17","Statement":[]}
TRUST
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
}'''
    root = _write(tmp_path, "main.tf", tf)
    rep = analyze(root, "mpa")
    assert any(f.principal == "aws_iam_role.r" and f.rule == "ADMIN-WILDCARD"
               for f in rep.findings), "role의 managed_policy_arns가 해석돼야(FN=0)"
