"""CLI: python -m analyzer <repo_dir> [-o report.json] [--name NAME]"""
import argparse, sys
try:
    from .core.engine import analyze
    from .evidence.attach import attach_evidence
    from .report import to_json
except Exception as exc:
    # A caller may cap stderr to a few hundred characters. Put the actionable
    # startup exception first, while retaining the traceback and nonzero exit.
    print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"Analyzer Python: {sys.executable} ({sys.version_info.major}.{sys.version_info.minor})", file=sys.stderr)
    raise

def main(argv=None):
    # A broken parser installation must fail visibly, rather than letting every
    # file be skipped and presenting an empty report as a successful analysis.
    try:
        import hcl2
        hcl2.loads('locals { parser_startup_check = true }')
    except Exception as exc:
        print(f"Terraform parser startup check failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    ap = argparse.ArgumentParser(prog="analyzer", description="IaC 보안 분석(결정론 판정 + 근거 부착)")
    ap.add_argument("repo", help="Terraform 레포 경로")
    ap.add_argument("-o", "--out", help="리포트 JSON 출력 경로(미지정 시 stdout)")
    ap.add_argument("--name", help="레포 표시 이름")
    ap.add_argument("--usage", help="정규화 CloudTrail usage JSON(옵션, RUNTIME_ENHANCED)")
    a = ap.parse_args(argv)
    report = analyze(a.repo, a.name)
    attach_evidence(report)
    usage = None
    if a.usage:
        import json as _json
        with open(a.usage, encoding="utf-8") as _f:
            usage = _json.load(_f)
    js = to_json(report, usage)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(js)
        s = report.stats
        print(f"[{report.repo}] findings={s['findings_total']} "
              f"(CONFIRMED={s['confirmed']}, POTENTIAL={s['potential']}) → {a.out}")
    else:
        print(js)
    return 0

if __name__ == "__main__":
    sys.exit(main())
