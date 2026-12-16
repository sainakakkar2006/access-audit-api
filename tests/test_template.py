"""Safety checks for the CloudFormation template.

The Function URL has no login, so anyone who finds it can call it. These
tests read deploy/template.json with the standard library and fail if the
limits that keep that safe go missing: least privilege for the role, a
concurrency cap, log retention and a budget alert. They need no AWS account.
"""
import json
from pathlib import Path

import pytest

from test_build_lambda import handler_string, resolve

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "deploy" / "template.json"


@pytest.fixture(scope="module")
def template():
    return json.loads(TEMPLATE.read_text())


def resources_of_type(template, kind):
    return [r["Properties"] for r in template["Resources"].values() if r["Type"] == kind]


def only(template, kind):
    found = resources_of_type(template, kind)
    assert len(found) == 1, f"expected one {kind}, found {len(found)}"
    return found[0]


def as_list(value):
    return value if isinstance(value, list) else [value]


def all_statements(role):
    statements = list(as_list(role["AssumeRolePolicyDocument"]["Statement"]))
    for policy in role.get("Policies", []):
        statements.extend(as_list(policy["PolicyDocument"]["Statement"]))
    return statements


def test_no_wildcard_in_any_iam_action(template):
    for role in resources_of_type(template, "AWS::IAM::Role"):
        for statement in all_statements(role):
            for action in as_list(statement.get("Action", [])):
                assert "*" not in action, f"wildcard action {action!r}"
            assert "NotAction" not in statement


def test_role_has_no_managed_policies(template):
    for role in resources_of_type(template, "AWS::IAM::Role"):
        assert not role.get("ManagedPolicyArns")


def test_role_may_only_write_to_its_own_log_group(template):
    role = only(template, "AWS::IAM::Role")
    statements = [s for p in role["Policies"] for s in as_list(p["PolicyDocument"]["Statement"])]

    assert len(statements) == 1
    assert sorted(as_list(statements[0]["Action"])) == ["logs:CreateLogStream", "logs:PutLogEvents"]
    assert statements[0]["Resource"] == {"Fn::GetAtt": ["LogGroup", "Arn"]}


def test_function_has_a_concurrency_cap_of_two(template):
    function = only(template, "AWS::Lambda::Function")

    assert function.get("ReservedConcurrentExecutions") == 2


def test_public_url_requires_a_concurrency_cap(template):
    function = only(template, "AWS::Lambda::Function")
    for url in resources_of_type(template, "AWS::Lambda::Url"):
        if url["AuthType"] == "NONE":
            cap = function.get("ReservedConcurrentExecutions")
            assert isinstance(cap, int) and 1 <= cap <= 2, "a URL with no login needs a small concurrency cap"


def test_url_and_permission_match(template):
    url = only(template, "AWS::Lambda::Url")
    permission = only(template, "AWS::Lambda::Permission")

    assert url["AuthType"] == "NONE"
    assert permission["Action"] == "lambda:InvokeFunctionUrl"
    assert permission["FunctionUrlAuthType"] == url["AuthType"]


def test_function_settings(template):
    function = only(template, "AWS::Lambda::Function")

    assert function["Runtime"] == "python3.12"
    assert function["Architectures"] == ["arm64"]
    assert function["MemorySize"] == 256
    assert function["Timeout"] == 10
    assert function["Code"] == {"S3Bucket": {"Ref": "CodeBucket"}, "S3Key": {"Ref": "CodeKey"}}


def test_template_handler_matches_build_script_and_code(template):
    function = only(template, "AWS::Lambda::Function")

    assert function["Handler"] == handler_string()
    assert callable(resolve(function["Handler"]))


def test_log_group_is_the_functions_and_keeps_logs_seven_days(template):
    log_group = only(template, "AWS::Logs::LogGroup")

    assert log_group.get("RetentionInDays") == 7
    assert log_group["LogGroupName"] == {"Fn::Sub": "/aws/lambda/${FunctionName}"}


def test_monthly_budget_alerts_at_80_percent_of_one_dollar(template):
    budget = only(template, "AWS::Budgets::Budget")

    assert budget["Budget"]["BudgetType"] == "COST"
    assert budget["Budget"]["TimeUnit"] == "MONTHLY"
    assert budget["Budget"]["BudgetLimit"] == {"Amount": 1, "Unit": "USD"}

    notification = budget["NotificationsWithSubscribers"][0]
    assert notification["Notification"]["NotificationType"] == "ACTUAL"
    assert notification["Notification"]["Threshold"] == 80
    assert notification["Notification"]["ThresholdType"] == "PERCENTAGE"
    assert notification["Subscribers"] == [{"SubscriptionType": "EMAIL", "Address": {"Ref": "AlertEmail"}}]


def test_alert_email_has_no_default(template):
    assert "Default" not in template["Parameters"]["AlertEmail"]


def test_output_gives_the_function_url(template):
    assert template["Outputs"]["FunctionUrl"]["Value"] == {"Fn::GetAtt": ["FunctionUrl", "FunctionUrl"]}


def test_deploy_script_uses_the_learning_profile_in_us_east_2():
    text = (ROOT / "scripts" / "deploy.sh").read_text()

    assert "deploy/template.json" in text
    assert 'PROFILE="learning"' in text
    assert 'REGION="us-east-2"' in text
    assert "--capabilities CAPABILITY_IAM" in text
