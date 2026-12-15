#!/usr/bin/env bash
# Build build/lambda.zip for AWS Lambda (Python 3.12 on arm64).
# This needs no Docker. pip downloads wheels made for Linux on arm64,
# so the zip works on Lambda even when it is built on a Mac.
set -euo pipefail

# Lambda calls this function. The CloudFormation template uses the same string.
HANDLER="logguard.aws_lambda.handler"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
PACKAGE="$BUILD/package"
ZIP="$BUILD/lambda.zip"

rm -rf "$PACKAGE" "$ZIP"
mkdir -p "$PACKAGE"

echo "Installing LogGuard and its packages for arm64 Lambda."
python3 -m pip install \
  --quiet \
  --platform manylinux2014_aarch64 \
  --implementation cp \
  --python-version 3.12 \
  --only-binary=:all: \
  --target "$PACKAGE" \
  "$ROOT[aws]"

# Caches and package metadata are not needed at run time.
find "$PACKAGE" -type d -name "__pycache__" -prune -exec rm -rf {} +

echo "Zipping the package."
(cd "$PACKAGE" && zip -q -r "$ZIP" .)

echo "Built $ZIP"
echo "Handler: $HANDLER"
