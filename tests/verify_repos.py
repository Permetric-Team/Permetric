"""Verify each dev repo produces exactly the planned findings."""
import os, json, tempfile, subprocess, shutil, sys

PROVIDER = 'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws", version = "~> 5.0" }\n  }\n}\nprovider "aws" { region = "ap-northeast-2" }\n'

REPOS = {
    "repo_900001": {
        "name": "acme-corp/infra-aws-production",
        "expected": ["ADMIN-WILDCARD", "TRUST-PUBLIC"],
        "files": {
            "provider.tf": PROVIDER,
            "iam.tf": (
                'resource "aws_iam_role" "admin" {\n'
                '  name = "production-admin"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "admin_full" {\n'
                '  name = "full-access"\n'
                '  role = "${aws_iam_role.admin.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
    "repo_900002": {
        "name": "acme-corp/terraform-iam-roles",
        "expected": ["PRIVESC-PASSROLE", "PRIVESC-POLICY"],
        "files": {
            "provider.tf": PROVIDER,
            "iam_roles.tf": (
                'resource "aws_iam_role" "ci_deployer" {\n'
                '  name = "ci-deployer"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "ci_deployer_perms" {\n'
                '  name = "ci-deployer-permissions"\n'
                '  role = "${aws_iam_role.ci_deployer.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},{"Effect":"Allow","Action":["lambda:CreateFunction","lambda:UpdateFunctionCode"],"Resource":"*"},{"Effect":"Allow","Action":["iam:AttachRolePolicy"],"Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
    "repo_900003": {
        "name": "acme-corp/data-platform-infra",
        "expected": ["CRED-THEFT", "SERVICE-ADMIN"],
        "files": {
            "provider.tf": PROVIDER,
            "iam_data_team.tf": (
                'resource "aws_iam_role" "data_engineer" {\n'
                '  name = "data-engineer"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"glue.amazonaws.com"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "data_eng_access" {\n'
                '  name = "data-access"\n'
                '  role = "${aws_iam_role.data_engineer.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"},{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:CreateLoginProfile"],"Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
    "repo_900004": {
        "name": "acme-corp/k8s-cluster-aws",
        "expected": ["S3-PUBLIC", "TRUST-PUBLIC"],
        "files": {
            "provider.tf": PROVIDER,
            "storage.tf": (
                'resource "aws_s3_bucket" "logs" {\n'
                '  bucket = "k8s-cluster-logs"\n'
                '}\n\n'
                'resource "aws_s3_bucket_policy" "logs_public" {\n'
                '  bucket = "${aws_s3_bucket.logs.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Sid":"PublicLogs","Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::k8s-cluster-logs","arn:aws:s3:::k8s-cluster-logs/*"]}]}\n'
                'EOF\n}\n'
            ),
            "iam_node.tf": (
                'resource "aws_iam_role" "node_role" {\n'
                '  name = "k8s-node-role"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc123"}}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "node_perms" {\n'
                '  name = "node-perms"\n'
                '  role = "${aws_iam_role.node_role.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:DescribeInstances","eks:DescribeCluster"],"Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
    "repo_900005": {
        "name": "acme-corp/lambda-api-gateway",
        "expected": [],
        "files": {
            "provider.tf": PROVIDER,
            "iam_lambda.tf": (
                'resource "aws_iam_role" "api_lambda" {\n'
                '  name = "api-gateway-lambda"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "lambda_logs" {\n'
                '  name = "lambda-cloudwatch"\n'
                '  role = "${aws_iam_role.api_lambda.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"arn:aws:logs:ap-northeast-2:123456789012:log-group:/aws/lambda/api-*"}]}\n'
                'EOF\n}\n'
            ),
            "dynamodb.tf": (
                'resource "aws_iam_role_policy" "lambda_dynamo" {\n'
                '  name = "lambda-dynamodb"\n'
                '  role = "${aws_iam_role.api_lambda.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","dynamodb:Query"],"Resource":"arn:aws:dynamodb:ap-northeast-2:123456789012:table/api-sessions"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
    "repo_900006": {
        "name": "acme-corp/cross-account-access",
        "expected": ["ADMIN-WILDCARD", "PRIVESC-PASSROLE", "TRUST-PUBLIC"],
        "files": {
            "provider.tf": PROVIDER,
            "iam_org_admin.tf": (
                'resource "aws_iam_role" "org_admin" {\n'
                '  name = "org-admin-cross-account"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"AWS":"*"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "org_admin_full" {\n'
                '  name = "org-full-access"\n'
                '  role = "${aws_iam_role.org_admin.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
            "iam_workload.tf": (
                'resource "aws_iam_role" "workload_deployer" {\n'
                '  name = "workload-deployer"\n'
                '  assume_role_policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Action":"sts:AssumeRole","Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"}}]}\n'
                'EOF\n}\n\n'
                'resource "aws_iam_role_policy" "workload_deploy_perms" {\n'
                '  name = "workload-deploy"\n'
                '  role = "${aws_iam_role.workload_deployer.id}"\n'
                '  policy = <<EOF\n'
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"},{"Effect":"Allow","Action":["ec2:RunInstances","lambda:CreateFunction"],"Resource":"*"}]}\n'
                'EOF\n}\n'
            ),
        },
    },
}


def main():
    results = []
    for repo_id, spec in REPOS.items():
        tmp = tempfile.mkdtemp(prefix=f"iacsec-{repo_id}-")
        try:
            for fname, content in spec["files"].items():
                with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
                    f.write(content)
            report_path = os.path.join(tmp, "report.json")
            proc = subprocess.run(
                ["python", "-m", "analyzer", tmp, "-o", report_path, "--name", spec["name"]],
                capture_output=True, text=True, encoding="utf-8", errors="replace"
            )
            if proc.returncode != 0:
                results.append((repo_id, "ERROR", f"analyzer error: {proc.stderr[:200]}", spec))
                continue
            with open(report_path, "r", encoding="utf-8") as f:
                report = json.load(f)
            actual_rules = sorted(set(f["rule"] for f in report.get("findings", [])))
            expected_rules = sorted(spec["expected"])
            findings = report.get("findings", [])
            nodes = len(report.get("graph", {}).get("nodes", []))
            edges = len(report.get("graph", {}).get("edges", []))
            tiers = {f["rule"]: f["tier"] for f in findings}

            match = actual_rules == expected_rules
            status = "PASS" if match else "FAIL"
            results.append((repo_id, status, {
                "expected": expected_rules,
                "actual": actual_rules,
                "count": len(findings),
                "tiers": tiers,
                "nodes": nodes,
                "edges": edges,
            }, spec))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    print("=" * 70)
    print("  ANALYZER VERIFICATION: 6 REPOS")
    print("=" * 70)
    for repo_id, status, info, spec in results:
        icon = "[PASS]" if status == "PASS" else "[FAIL]" if status == "FAIL" else "[ERR!]"
        print(f"\n{icon} {repo_id} ({spec['name']})")
        if isinstance(info, str):
            print(f"       {info}")
        else:
            print(f"       expected: {info['expected']}")
            print(f"       actual:   {info['actual']}")
            print(f"       findings: {info['count']} | tiers: {info['tiers']}")
            print(f"       graph:    {info['nodes']} nodes, {info['edges']} edges")

    print("\n" + "=" * 70)
    passed = sum(1 for _, s, _, _ in results if s == "PASS")
    total = len(results)
    print(f"  RESULT: {passed}/{total} PASSED")
    print("=" * 70)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
