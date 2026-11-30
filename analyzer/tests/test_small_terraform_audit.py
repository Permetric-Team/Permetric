"""Small real Terraform inputs: parser -> verdict -> evidence -> verification.

The checked-in fixtures record expected behavior, not generated report snapshots.
"""
import json
from pathlib import Path

import pytest

from analyzer.core.engine import analyze
from analyzer.evidence.attach import attach_evidence
from analyzer.report import to_json

CASES = json.loads((Path(__file__).parent / 'fixtures' / 'small_terraform_audit.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('case', CASES, ids=lambda case: case['case'])
def test_small_terraform_pipeline(case, tmp_path):
    (tmp_path / 'main.tf').write_text(case['terraform'], encoding='utf-8')

    def run():
        report = analyze(str(tmp_path), case['case'])
        attach_evidence(report)
        return to_json(report)

    first = run()
    assert first == run(), 'Repeated analysis must produce byte-identical JSON'
    report = json.loads(first)
    findings = [f for f in report['findings']
                if f['principal'] == case['actor']
                and (case['rule'] is None or f['rule'] == case['rule'])]
    assert sorted(f['tier'] for f in findings) == sorted(case['expected'])
    if case['expected_verification']:
        assert all(f['verification']['status'] == case['expected_verification'] for f in findings)
    for finding in findings:
        assert finding['source_file'] == 'main.tf'
        assert finding['source_line'] > 0
        assert finding['decision_trace']
