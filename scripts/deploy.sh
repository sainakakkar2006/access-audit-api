#!/usr/bin/env bash
# Build the Lambda zip, upload it to S3 and deploy the CloudFormation stack.
# Usage: scripts/deploy.sh <s3 bucket> <budget alert email>
# The bucket must already exist in us-east-2. This creates real AWS resources.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: scripts/deploy.sh <s3 bucket> <budget alert email>" >&2
  exit 1
fi

BUCKET="$1"
EMAIL="$2"
PROFILE="learning"
REGION="us-east-2"
STACK="logguard-api"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ZIP="$ROOT/build/lambda.zip"

bash "$ROOT/scripts/build_lambda.sh"

# The key holds a hash of the zip. A new build gets a new key, so
# CloudFormation sees the change and updates the function code.
HASH="$(shasum -a 256 "$ZIP" | cut -c1-12)"
KEY="logguard/lambda-$HASH.zip"

echo "Uploading the zip to s3://$BUCKET/$KEY."
aws s3 cp "$ZIP" "s3://$BUCKET/$KEY" --profile "$PROFILE" --region "$REGION"

echo "Deploying the stack $STACK."
aws cloudformation deploy \
  --template-file "$ROOT/deploy/template.json" \
  --stack-name "$STACK" \
  --parameter-overrides "CodeBucket=$BUCKET" "CodeKey=$KEY" "AlertEmail=$EMAIL" \
  --capabilities CAPABILITY_IAM \
  --profile "$PROFILE" \
  --region "$REGION"

echo "Function URL:"
aws cloudformation describe-stacks \
  --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='FunctionUrl'].OutputValue" \
  --output text \
  --profile "$PROFILE" \
  --region "$REGION"
