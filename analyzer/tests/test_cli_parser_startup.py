"""A broken parser installation must not produce a successful empty report."""
import hcl2

from analyzer import __main__ as cli


def test_broken_parser_fails_before_analysis(monkeypatch, capsys, tmp_path):
    called = []

    def broken_parser(_text):
        raise AttributeError("module 'hcl2' has no attribute 'loads'")

    monkeypatch.setattr(hcl2, 'loads', broken_parser)
    monkeypatch.setattr(cli, 'analyze', lambda *_: called.append(True))
    assert cli.main([str(tmp_path)]) == 1
    assert not called
    assert 'Terraform parser startup check failed: AttributeError' in capsys.readouterr().err
