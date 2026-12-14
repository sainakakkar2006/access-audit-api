"""The Lambda handler must give the same answers as the API itself.

These tests build the event a Lambda Function URL sends (payload format
2.0) and call the handler directly, so they run with no AWS account.
"""
import base64
import json

from logguard.aws_lambda import handler

FAILED = "Apr 26 12:00:00 vm sshd[10]: Failed password for root from 203.0.113.4 port 53122 ssh2"


def function_url_event(method, path, body=None, base64_body=False):
    raw = json.dumps(body) if body is not None else ""
    if base64_body:
        raw = base64.b64encode(raw.encode()).decode()
    return {
        "version": "2.0",
        "routeKey": "$default",
        "rawPath": path,
        "rawQueryString": "",
        "headers": {"content-type": "application/json", "host": "example.lambda-url.us-east-2.on.aws"},
        "requestContext": {
            "accountId": "anonymous",
            "apiId": "example",
            "domainName": "example.lambda-url.us-east-2.on.aws",
            "domainPrefix": "example",
            "http": {
                "method": method,
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "198.51.100.7",
                "userAgent": "pytest",
            },
            "requestId": "test-request",
            "routeKey": "$default",
            "stage": "$default",
            "time": "13/Dec/2026:20:00:00 +0000",
            "timeEpoch": 1797192000000,
        },
        "body": raw,
        "isBase64Encoded": base64_body,
    }


def call(event):
    response = handler(event, None)
    return response["statusCode"], json.loads(response["body"])


def test_health_through_lambda():
    status, body = call(function_url_event("GET", "/health"))

    assert status == 200
    assert body == {"status": "ok"}


def test_analyze_through_lambda_finds_the_attacking_ip():
    status, body = call(function_url_event("POST", "/analyze", {"threshold": 1, "lines": [FAILED]}))

    assert status == 200
    assert body["suspicious_ips"][0]["ip"] == "203.0.113.4"


def test_analyze_accepts_a_base64_body():
    # Function URLs send binary or encoded bodies as base64.
    status, body = call(
        function_url_event("POST", "/analyze", {"threshold": 1, "lines": [FAILED]}, base64_body=True)
    )

    assert status == 200
    assert body["suspicious_ips"][0]["ip"] == "203.0.113.4"


def test_bad_request_is_rejected_the_same_way_as_the_api():
    # An empty list of lines fails validation in the API, so it must fail here too.
    status, _ = call(function_url_event("POST", "/analyze", {"lines": []}))

    assert status == 422


def test_unknown_path_is_404():
    status, _ = call(function_url_event("GET", "/does-not-exist"))

    assert status == 404
