#!/usr/bin/env bash
# Run step of action.yml; also runnable locally (see docs/github-action.md).
set -eo pipefail
if [[ "$FAIL_ON_ADDED" != true && "$FAIL_ON_ADDED" != false ]]; then
  echo "::error::fail-on-added must be true or false"
  exit 1
fi
report_dir="$(mktemp -d "$RUNNER_TEMP/sandsmith-review.XXXXXXXX")"
(cd "$ACTION_DIRECTORY" && CGO_ENABLED=0 go build -o "$report_dir/sandsmith" ./cmd/sandsmith)
"$report_dir/sandsmith" diff --base "$TRACE_BASE" --head "$TRACE_HEAD" --phase "$TRACE_PHASE" --format markdown --output "$report_dir/report.md"
"$report_dir/sandsmith" diff --base "$TRACE_BASE" --head "$TRACE_HEAD" --phase "$TRACE_PHASE" --format json --output "$report_dir/diff.json"
read -r added removed < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["added"]),len(d["removed"]))' "$report_dir/diff.json")
cat "$report_dir/report.md" >> "$GITHUB_STEP_SUMMARY"
{
  echo "added-count=$added"
  echo "removed-count=$removed"
  echo "report-path=$report_dir/report.md"
} >> "$GITHUB_OUTPUT"
if [[ "$FAIL_ON_ADDED" == true && "$added" -gt 0 ]]; then
  echo "::error::SandSmith detected $added new syscall(s). Review the job summary."
  exit 1
fi
