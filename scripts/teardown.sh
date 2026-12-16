#!/usr/bin/env bash
# Delete the LogGuard stack: the function, its URL, role, log group and budget.
# The zip in S3 stays. Delete it by hand if you no longer need it.
set -euo pipefail

PROFILE="learning"
REGION="us-east-2"
STACK="logguard-api"

echo "Deleting the stack $STACK."
aws cloudformation delete-stack --stack-name "$STACK" --profile "$PROFILE" --region "$REGION"
aws cloudformation wait stack-delete-complete --stack-name "$STACK" --profile "$PROFILE" --region "$REGION"
echo "Deleted $STACK."
