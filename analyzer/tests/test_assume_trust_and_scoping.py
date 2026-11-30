"""회귀 테스트 — 위임 경로의 신뢰정책·Deny·대상 매칭, 서브섬션, CONFIRMED 성립 조건.

2026-11-19 제보 9건을 그대로 고정한다. 각 테스트는 최소 Terraform 을 임시 디렉터리에 만들어
실제 엔진(analyze)에 넣는다.
"""
from __future__ import annotations

from analyzer.core.engine import analyze
from analyzer.core.model import PolicyDoc, Statement
from analyzer.core.simulator import trust_sim

ACCT = "111122223333"
EC2 = '{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}'
ADMIN = '{"Effect":"Allow","Action":"*","Resource":"*"}'
ASSUME_ADMIN_REF = '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"${aws_iam_role.admin.arn}"}'


def _trust_role(logical: str) -> str:
    return ('{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:role/%s"},"Action":"sts:AssumeRole"}'
            % (ACCT, logical))


def _role(name: str, logical: str, trust: str, policy: str | None = None) -> str:
    out = (f'resource "aws_iam_role" "{name}" {{\n  name = "{logical}"\n'
           f'  assume_role_policy = <<TRUST\n{{ "Version":"2012-10-17","Statement":[{trust}] }}\nTRUST\n}}\n')
    if policy is not None:
        out += (f'resource "aws_iam_role_policy" "{name}_p" {{\n  name = "{logical}-inline"\n'
                f'  role = aws_iam_role.{name}.id\n'
                f'  policy = <<POLICY\n{{ "Version":"2012-10-17","Statement":[{policy}] }}\nPOLICY\n}}\n')
    return out


def _run(tmp_path, tf: str):
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    return analyze(str(tmp_path), "t").findings


def _reach(findings, principal="aws_iam_role.caller"):
    return [f for f in findings if f.rule == "REACH-ASSUME-ADMIN" and f.principal == principal]


# ── 1. AssumeRole 경로: 신뢰정책·Deny ─────────────────────────────────
def test_service_only_trust_is_not_a_path(tmp_path):
    """대상 역할이 EC2 서비스만 신뢰하면 다른 역할은 위임할 수 없다 → 경로 없음."""
    fs = _run(tmp_path, _role("admin", "admin-role", EC2, ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    assert _reach(fs) == []


def test_trust_allowing_caller_is_confirmed(tmp_path):
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    assert [f.tier for f in _reach(fs)] == ["CONFIRMED"]


def test_trust_naming_another_role_is_not_a_path(tmp_path):
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("someone-else"), ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    assert _reach(fs) == []


def test_caller_explicit_deny_is_not_confirmed(tmp_path):
    deny = '{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"${aws_iam_role.admin.arn}"}'
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF + "," + deny))
    r = _reach(fs)
    assert [f.tier for f in r] == ["POTENTIAL"]
    assert "Deny" in r[0].reason_potential


def test_caller_deny_on_unrelated_role_does_not_demote(tmp_path):
    deny = '{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"arn:aws:iam::%s:role/other"}' % ACCT
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF + "," + deny))
    assert [f.tier for f in _reach(fs)] == ["CONFIRMED"]


def test_trust_explicit_deny_is_not_confirmed(tmp_path):
    deny = ('{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::%s:role/caller-role"},'
            '"Action":"sts:AssumeRole"}' % ACCT)
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role") + "," + deny, ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    r = _reach(fs)
    assert [f.tier for f in r] == ["POTENTIAL"]
    assert "Deny" in r[0].reason_potential


def test_account_root_trust_without_evidence_is_potential(tmp_path):
    """신뢰정책이 계정 루트를 허용하지만 그 계정이 이 레포의 계정이라는 근거가 없으면 판정 불가."""
    root = '{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}'
    fs = _run(tmp_path, _role("admin", "admin-role", root, ADMIN)
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    r = _reach(fs)
    assert [f.tier for f in r] == ["POTENTIAL"]
    assert "999988887777" in r[0].reason_potential


def test_account_root_trust_with_evidence_is_confirmed(tmp_path):
    """같은 계정 ID 가 레포 안 역할 이름과 함께 쓰였으면(배포 계정 근거) 계정 루트 신뢰는 성립."""
    root = '{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"sts:AssumeRole"}' % ACCT
    fs = _run(tmp_path, _role("admin", "admin-role", root, ADMIN)
              + _role("other", "other-role", _trust_role("caller-role"))
              + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    assert [f.tier for f in _reach(fs)] == ["CONFIRMED"]


def test_user_is_never_an_assume_target(tmp_path):
    """sts:AssumeRole 의 대상은 역할뿐 — 관리자 '유저'로는 경로를 만들지 않는다."""
    tf = ('resource "aws_iam_user" "boss" {\n  name = "boss"\n}\n'
          'resource "aws_iam_user_policy" "boss_p" {\n  name = "p"\n  user = aws_iam_user.boss.id\n'
          '  policy = <<POLICY\n{ "Version":"2012-10-17","Statement":[' + ADMIN + '] }\nPOLICY\n}\n'
          + _role("caller", "caller-role", EC2,
                  '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}'))
    assert _reach(_run(tmp_path, tf)) == []


# ── 2. 대상 역할 매칭 ────────────────────────────────────────────────
def test_admin_backup_does_not_match_admin(tmp_path):
    """admin_backup 만 위임 대상으로 지정했으면 별개 역할 admin 으로 경로가 생기면 안 된다."""
    backup = '{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}'
    assume = '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"${aws_iam_role.admin_backup.arn}"}'
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
              + _role("admin_backup", "admin-backup-role", _trust_role("caller-role"), backup)
              + _role("caller", "caller-role", EC2, assume))
    assert _reach(fs) == []


def test_arn_and_reference_forms_give_the_same_path(tmp_path):
    arn = '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::%s:role/admin-role"}' % ACCT
    base = _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
    d1, d2 = tmp_path / "ref", tmp_path / "arn"
    d1.mkdir()
    d2.mkdir()
    by_ref = _reach(_run(d1, base + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF)))
    by_arn = _reach(_run(d2, base + _role("caller", "caller-role", EC2, arn)))
    assert [(f.tier, f.resources) for f in by_ref] == [(f.tier, f.resources) for f in by_arn]
    assert [f.tier for f in by_arn] == ["CONFIRMED"]


def test_arn_of_a_different_role_name_does_not_match(tmp_path):
    arn = '{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::%s:role/admin-role-2"}' % ACCT
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
              + _role("caller", "caller-role", EC2, arn))
    assert _reach(fs) == []


# ── 3. 서브섬션·출발점 ───────────────────────────────────────────────
MIXED_COND = ('{"Effect":"Allow","Action":"*","Resource":"*",'
              '"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}')
PASS_LAUNCH = '{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction"],"Resource":"*"}'


def test_potential_admin_does_not_hide_confirmed_passrole(tmp_path):
    fs = _run(tmp_path, _role("mixed", "mixed-role", EC2, MIXED_COND + "," + PASS_LAUNCH))
    got = {(f.rule, f.tier) for f in fs}
    assert ("ADMIN-WILDCARD", "POTENTIAL") in got
    assert ("PRIVESC-PASSROLE", "CONFIRMED") in got


def test_potential_admin_by_deny_does_not_hide_confirmed_passrole(tmp_path):
    pol = (ADMIN + ',{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"},' + PASS_LAUNCH)
    got = {(f.rule, f.tier) for f in _run(tmp_path, _role("mixed", "mixed-role", EC2, pol))}
    assert ("ADMIN-WILDCARD", "POTENTIAL") in got
    assert ("PRIVESC-PASSROLE", "CONFIRMED") in got


def test_confirmed_admin_still_absorbs_lower_findings(tmp_path):
    """확정 관리자는 기존대로 하위 기법을 흡수한다(노이즈 방지 유지)."""
    fs = _run(tmp_path, _role("boss", "boss-role", EC2, ADMIN + "," + PASS_LAUNCH))
    assert [(f.rule, f.tier) for f in fs] == [("ADMIN-WILDCARD", "CONFIRMED")]


def test_potential_admin_is_still_a_start_point(tmp_path):
    fs = _run(tmp_path, _role("admin", "admin-role", _trust_role("mixed-role"), ADMIN)
              + _role("mixed", "mixed-role", EC2, MIXED_COND + "," + ASSUME_ADMIN_REF))
    assert [f.tier for f in _reach(fs, "aws_iam_role.mixed")] == ["CONFIRMED"]


# ── 4. CONFIRMED 성립 조건 ───────────────────────────────────────────
def _user_with(policy: str) -> str:
    return ('resource "aws_iam_user" "dev" {\n  name = "dev"\n}\n'
            'resource "aws_iam_user_policy" "dev_p" {\n  name = "p"\n  user = aws_iam_user.dev.id\n'
            '  policy = <<POLICY\n{ "Version":"2012-10-17","Statement":[' + policy + '] }\nPOLICY\n}\n')


def test_own_access_key_only_is_not_cred_theft(tmp_path):
    pol = ('{"Effect":"Allow","Action":"iam:CreateAccessKey",'
           '"Resource":"arn:aws:iam::*:user/$${aws:username}"}')
    assert [f for f in _run(tmp_path, _user_with(pol)) if f.rule == "CRED-THEFT"] == []


def test_access_key_for_any_user_is_still_cred_theft(tmp_path):
    pol = '{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}'
    assert [(f.rule, f.tier) for f in _run(tmp_path, _user_with(pol))] == [("CRED-THEFT", "CONFIRMED")]


def test_access_key_for_self_and_others_is_still_cred_theft(tmp_path):
    pol = ('{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":'
           '["arn:aws:iam::*:user/$${aws:username}","arn:aws:iam::*:user/admin"]}')
    assert [f.rule for f in _run(tmp_path, _user_with(pol))] == ["CRED-THEFT"]


LAMBDA_TRUST = '{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}'
LAUNCH = '{"Effect":"Allow","Action":"lambda:CreateFunction","Resource":"*"}'


def _passrole(tmp_path, target_policy, resource="${aws_iam_role.target.arn}"):
    pas = '{"Effect":"Allow","Action":"iam:PassRole","Resource":"%s"}' % resource
    fs = _run(tmp_path, _role("target", "target-role", LAMBDA_TRUST, target_policy)
              + _role("deployer", "deployer-role", EC2, pas + "," + LAUNCH))
    return [f for f in fs if f.rule == "PRIVESC-PASSROLE"]


def test_passrole_to_role_without_permissions_is_not_escalation(tmp_path):
    assert _passrole(tmp_path, None) == []


def test_passrole_to_role_with_permissions_is_confirmed(tmp_path):
    r = _passrole(tmp_path, '{"Effect":"Allow","Action":"s3:*","Resource":"*"}')
    assert [f.tier for f in r] == ["CONFIRMED"]


def test_passrole_to_role_outside_repo_is_potential(tmp_path):
    r = _passrole(tmp_path, None, resource="arn:aws:iam::%s:role/not-in-this-repo" % ACCT)
    assert [f.tier for f in r] == ["POTENTIAL"]


def test_passrole_wildcard_resource_unchanged(tmp_path):
    assert [f.tier for f in _passrole(tmp_path, None, resource="*")] == ["CONFIRMED"]


# ── trust_sim 단위 ───────────────────────────────────────────────────
def _doc(*stmts: Statement) -> PolicyDoc:
    return PolicyDoc(statements=list(stmts))


def _trust_stmt(principal: str, effect: str = "Allow", **kw) -> Statement:
    return Statement(effect=effect, actions=("sts:AssumeRole",), resources=(),
                     principals=(principal,), **kw)


def test_trust_sim_principal_forms():
    args = ("aws_iam_role.caller", "caller-role", "role", {ACCT})
    yes = [
        "*",
        "${aws_iam_role.caller.arn}",
        f"arn:aws:iam::{ACCT}:role/caller-role",
        f"arn:aws:iam::{ACCT}:root",
        ACCT,
        "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root",
    ]
    for p in yes:
        assert trust_sim.trust_allows(_doc(_trust_stmt(p)), *args)[0] == trust_sim.YES, p
    no = [
        "ec2.amazonaws.com",
        "${aws_iam_role.other.arn}",
        f"arn:aws:iam::{ACCT}:role/caller-role-2",
        f"arn:aws:iam::{ACCT}:user/caller-role",
        f"arn:aws:iam::{ACCT}:saml-provider/corp",
    ]
    for p in no:
        assert trust_sim.trust_allows(_doc(_trust_stmt(p)), *args)[0] == trust_sim.NO, p
    unknown = ["arn:aws:iam::999988887777:root", "${var.trusted_arn}"]
    for p in unknown:
        assert trust_sim.trust_allows(_doc(_trust_stmt(p)), *args)[0] == trust_sim.UNKNOWN, p


def test_trust_sim_condition_and_missing_doc_are_unknown():
    args = ("aws_iam_role.caller", "caller-role", "role", {ACCT})
    assert trust_sim.trust_allows(_doc(_trust_stmt("*", has_condition=True)), *args)[0] == trust_sim.UNKNOWN
    assert trust_sim.trust_allows(None, *args)[0] == trust_sim.UNKNOWN
    assert trust_sim.trust_allows(PolicyDoc(raw_ok=False), *args)[0] == trust_sim.UNKNOWN


def test_match_entity_ref_is_exact_not_substring():
    m = trust_sim.match_entity_ref
    assert m("${aws_iam_role.admin_backup.arn}", "aws_iam_role.admin", "admin", "role") == trust_sim.NO
    assert m("${aws_iam_role.admin.arn}", "aws_iam_role.admin", "admin", "role") == trust_sim.YES
    assert m("arn:aws:iam::1:role/admin-backup", "aws_iam_role.admin", "admin", "role") == trust_sim.NO
    assert m("arn:aws:iam::1:role/adm*", "aws_iam_role.admin", "admin", "role") == trust_sim.YES
    assert m("${var.role_arn}", "aws_iam_role.admin", "admin", "role") == trust_sim.UNKNOWN


def test_reachability_is_deterministic(tmp_path):
    tf = (_role("admin", "admin-role", _trust_role("caller-role"), ADMIN)
          + _role("caller", "caller-role", EC2, ASSUME_ADMIN_REF))
    a = [(f.id, f.tier, f.reason_potential) for f in _run(tmp_path, tf)]
    b = [(f.id, f.tier, f.reason_potential) for f in _run(tmp_path, tf)]
    assert a == b
