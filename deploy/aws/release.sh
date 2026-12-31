#!/usr/bin/env bash
# Releases the packages in bin/lambda (build.py): release.sh <stack> <bucket> <CloudFormation role ARN>
#
# Order: upload, migrate the database, update the stack (10% of the traffic for 5 minutes, then all; everything
# goes back on a failed smoke test or an alarm), run every job once. Migrations only add to the schema, so the
# running version keeps working when a later step fails.
#
# The repository and its logs are public: errors are not printed here, only where to find them.
set -euo pipefail
stack=$1 bucket=$2 role=$3
cd "$(dirname "$0")/../.."
reply=$(mktemp)
trap 'rm -f "$reply"' EXIT

package() { basename bin/lambda/"$1"-*.zip; }
output() {
  aws cloudformation describe-stacks --stack-name "$stack" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}
invoke() { # function, payload
  local err
  err=$(aws lambda invoke --function-name "$1" --payload "$2" --cli-binary-format raw-in-base64-out \
    --cli-read-timeout 320 --query FunctionError --output text "$reply")
  if [[ $err != None ]]; then
    echo "::error::$1 failed. See its CloudWatch log group." && return 1
  fi
}

for name in api jobs migrate; do
  aws s3 cp --only-show-errors "bin/lambda/$(package "$name")" "s3://$bucket/packages/$(package "$name")"
done

echo "Migrating the database"
migrate=$(output MigrateFunction)
aws lambda update-function-code --function-name "$migrate" --s3-bucket "$bucket" --s3-key "packages/$(package migrate)" \
  --query LastUpdateStatus --output text
aws lambda wait function-updated-v2 --function-name "$migrate"
invoke "$migrate" '{"command":"up"}'
cat "$reply" && echo

echo "Updating $stack (about 7 minutes when the API changed)"
aws cloudformation deploy --stack-name "$stack" --template-file deploy/aws/template.yaml --role-arn "$role" \
  --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND --no-fail-on-empty-changeset \
  --parameter-overrides "ApiCodeKey=packages/$(package api)" "JobsCodeKey=packages/$(package jobs)" \
  "MigrateCodeKey=packages/$(package migrate)"

echo "Running every job once"
invoke "$(output JobsFunction)" '{"all":true}'
echo "Released"
