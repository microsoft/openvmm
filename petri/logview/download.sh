#!/bin/bash
# Note: All logs should start with the current path context since downloads
# are done in parallel and the logs are interspersed.

# Fail immediately if any command fails. This means that any non-recoverable
# failure requires human intervention since the lock file will not be cleared.
set -e

# parameters
dst="/media/temp/openvmm"
tmp="$dst/tmp"
lockfile="$tmp/lockfile"
runs_per_pipeline="50"

# Basic lock system to prevent multiple script instances from stepping on each
# other. This isn't atomic, but that shouldn't be an issue since this script is
# only invoked every several minutes on a schedule.
if [ -e "$lockfile" ]
then
    echo "Download script already running, exiting..."
    exit 1
fi
touch "$lockfile"

# The other scripts invoked by this one should be in the same directory.
SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

# Record the current direct so we can return to it if we change directories.
owd=$(pwd)

# Helper for merging JSON arrays.
jq_concat () {
    jq -n '$ARGS.positional | add' --jsonargs "$@"
}

# Helper for using the gh api to list recent workflow runs.
query_runs () {
    pipeline="$1"
    count="$2"

    gh api "/repos/microsoft/openvmm/actions/workflows/$pipeline/runs?status=completed&per_page=$count" \
        --jq '.workflow_runs | map({
            id: .id,
            attempt: .run_attempt
        })'
}

# Get latest attempts for the CI, PR, and PR Release pipelines.
ci_runs=$(query_runs "openvmm-ci.yaml" "$runs_per_pipeline")
pr_runs=$(query_runs "openvmm-pr.yaml" "$runs_per_pipeline")
pr_release_runs=$(query_runs "openvmm-pr-release.yaml" "10")

runs=$(jq_concat "$ci_runs" "$pr_runs" "$pr_release_runs")

# For each run, add any previous attempts
while read run
do
    id=$(echo $run | jq -r .id)
    attempt=$(echo $run | jq -r .attempt)

    for ((i=1; i<attempt; i++))
    do
        run_attempt=$(jq -n '[{
            id: ($ARGS.positional[0] | tonumber),
            attempt: ($ARGS.positional[1] | tonumber)
        }]' --args \
            "$id" \
            "$i" \
        )

        runs=$(jq_concat "$runs" "$run_attempt")
    done

done < <(jq -c '.[]' <<< "$runs")

# Split the JSON into one run per line and to download up to 10 runs
# simultaneously. Each run starts up to 10 artifact downloads for a maximum of
# 100. This is primarily to work around github throttling individual downloads.
jq -c '.[]' <<< "$runs" | sed 's/"/\\"/g' | xargs -P 10 -I {} "$SCRIPT_DIR/download_run.sh" "{}" "$dst/runs" "$tmp"

# Collect metadata from all runs into one file for fast website loading.
echo "Generating run summary"
jq -s 'map(del(.tests)) | sort_by(.time) | reverse' "$dst/runs/"*_*/index.json > "$dst/runs/index.json"

# The analyze script generates per-test statistics across all runs.
echo "Analyzing tests"
"$SCRIPT_DIR/analyze.sh" "$dst"

echo "Deleting old runs"
"$SCRIPT_DIR/cleanup.sh"

rm "$lockfile"

cd "$owd"
