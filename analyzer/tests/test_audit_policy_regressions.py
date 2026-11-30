from analyzer.core.model import Statement
from analyzer.core.simulator.policy_sim import stmt_allows_target
from analyzer.core.detection.rules import detect_trust, detect_s3_public, detect_for_principal
import pytest

@pytest.mark.parametrize('excluded', [('iam:*',), ('IAM:PASSROLE',), ('iam:Pass*',), ('*',)])
def test_notaction_excludes_matching_target(excluded):
    statement = Statement('Allow', excluded, ('*',), not_action=True)
    assert stmt_allows_target(statement, ('iam:PassRole',)) == (False, [])

def test_unexcluded_action_stays_a_potential_match():
    statement = Statement('Allow', ('s3:*',), ('*',), not_action=True)
    assert stmt_allows_target(statement, ('iam:PassRole',)) == (True, ['iam:PassRole'])

def test_public_trust_without_assume_action_is_not_assume_risk():
    statement = Statement('Allow', ('sts:TagSession',), ('*',), principals=('*',))
    assert detect_trust('role.test', [statement]) == []

def test_public_trust_with_overlapping_deny_is_not_confirmed():
    statements = [Statement(effect, ('sts:AssumeRole',), ('*',), principals=('*',)) for effect in ['Allow', 'Deny']]
    findings = detect_trust('role.test', statements)
    assert not any(f.tier == 'CONFIRMED' for f in findings)

def test_notprincipal_star_does_not_mean_public_trust():
    statement = Statement('Allow', ('sts:AssumeRole',), ('*',), principals=('*',), not_principal=True)
    assert detect_trust('role.test', [statement]) == []

def test_public_bucket_with_overlapping_deny_is_not_confirmed():
    statements = [Statement(effect, ('s3:GetObject',), ('arn:aws:s3:::example/*',), principals=('*',)) for effect in ['Allow', 'Deny']]
    findings = detect_s3_public('bucket.test', statements)
    assert not any(f.tier == 'CONFIRMED' for f in findings)

def test_notprincipal_star_does_not_mean_public_bucket():
    statement = Statement('Allow', ('s3:GetObject',), ('arn:aws:s3:::example/*',), principals=('*',), not_principal=True)
    assert detect_s3_public('bucket.test', [statement]) == []

def test_bucket_notaction_is_not_confirmed():
    statement = Statement('Allow', ('s3:DeleteObject',), ('arn:aws:s3:::example/*',), principals=('*',), not_action=True)
    assert not any(f.tier == 'CONFIRMED' for f in detect_s3_public('bucket.test', [statement]))

@pytest.mark.parametrize('action', ['lambda:InvokeFunction', 'lambda:UpdateFunctionCode'])
def test_lambda_non_role_assigning_action_does_not_prove_passrole(action):
    statement = Statement('Allow', ('iam:PassRole', action), ('*',))
    assert not any(f.rule == 'PRIVESC-PASSROLE' and f.tier == 'CONFIRMED' for f in detect_for_principal('role.test', [statement]))
