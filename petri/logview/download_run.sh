#!/bin/bash

set -e

# arguments
if [ $# -ne 3 ]; then
    echo "Usage: $0 <run> <dst> <tmp>"
    exit 1
fi
run="$1" # JSON object containing the run id and attempt.
dst="$2" # Base path for the local artifact cache.
tmp="$3" # Temporary directory to store artifact zip files.

SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

# Helper for merging JSON arrays.
# TODO: share this with download.sh if we need to share anything else.
jq_concat () {
    jq -n '$ARGS.positional | add' --jsonargs "$@"
}

# Helper for using the gh api to list artifacts for a given workflow run.
query_artifacts () {
    gh api "/repos/microsoft/openvmm/actions/runs/$1/artifacts?per_page=100&page=$2"
}

# Extract raw values from the JSON run argument.
id=$(echo $run | jq -r .id)
attempt=$(echo $run | jq -r .attempt)

rdst="$dst/${id}_$attempt"

# Skip if we've already processed this run.
# Comment this out if you need to repair partially downloaded runs.
if [ -d "$rdst" ]
then
    echo "$rdst already exists, skipping..."
    exit 0
fi

mkdir -p "$rdst"

# Get details about the run from the gh api
run_details=$(
    gh api "/repos/microsoft/openvmm/actions/runs/$id/attempts/$attempt" \
        --jq 'del(.actor, .triggering_actor, .head_commit.message, .repository)'
)

time=$(echo $run_details | jq -r .run_started_at)
branch=$(echo $run_details | jq -r .head_branch)
commit=$(echo $run_details | jq -r .head_sha)
fork=$(echo $run_details | jq -r .head_repository.owner.login)
author=$(echo $run_details | jq -r .head_commit.author.name)
title=$(echo $run_details | jq -r .display_title)
pipeline=$(echo $run_details | jq -r .name)

echo "$rdst: downloading $pipeline run $id attempt $attempt ($time)"

# query artifacts
artifacts=$(query_artifacts $id 1)

artifact_count=$(echo $artifacts | jq -r .total_count)
if [[ $artifact_count == "0" ]]
then
    echo "$rdst: No artifacts, skipping..."
    exit 0
fi

# We can only query 100 artifacts at a time, so
# query the rest if there are more.
artifacts=$(echo $artifacts | jq '.artifacts')
if [[ $artifact_count > "100" ]]
then
    last_page=$((artifact_count / 100 + 1))

    for ((i=2; i<=last_page; i++))
    do
        next_artifacts=$(query_artifacts $id $i | jq '.artifacts')
        artifacts=$(jq_concat "$artifacts" "$next_artifacts")
    done
fi

# Filter out just the vmm-tests-logs for the attempt in question. The artifacts
# must be the oldest of each name but newer than the start of the attempt.
artifacts=$(
    echo $artifacts | \
        jq -c --arg t "$time" 'map({
                time: .created_at,
                id: .id,
                name: .name,
                url: .archive_download_url
            })
            | map(select(.name | test("vmm-tests-logs")))
            | map(select(.time > $t))
            | sort_by(.time)
            | unique_by(.name)'
)

# This happens if all of the vmm-tests jobs failed or did not run.
if [[ $artifacts == "[]" ]]
then
    echo "$rdst: No vmm tests artifacts, skipping..."
    exit 0
fi

# Download and extract up to 10 artifacts from the run simultaneously.
jq -c '.[]' <<< "$artifacts" | sed 's/"/\\"/g' | xargs -P 10 -I {} "$SCRIPT_DIR/download_artifact.sh" "{}" "$rdst" "$tmp"

# Index tests for this run, recording pass/fail/unstable.
rindex="$rdst/index.json"
echo "$rdst: Building index"
tests=""
while read path
do
    name=$(basename $(dirname $path))
    job=$(basename $(dirname $(dirname $path)))
    url=${path#"$dst"}
    if [ -f "${path%.*}.passed" ]
    then
        status="0"
    elif [ -f "${path%.*}.failed_unstable" ]
    then
        status="1"
    # the .failed file may not exist
    else
        status="2"
    fi

    test=$(jq -n -c '{
        name: $ARGS.positional[0],
        job: $ARGS.positional[1],
        path: $ARGS.positional[2],
        status: ($ARGS.positional[3] | tonumber)
    }' --args \
        "$name" \
        "$job" \
        "$url" \
        "$status" \
    )

    tests+="$test"$'\n'
done < <(find "$rdst" -name petri.jsonl)

# Query for the associated PR, if one exists. Sometimes the commit doesn't
# exist either, so ignore that failure.
set +e
pr=$(gh api "/repos/$fork/openvmm/commits/$commit/pulls")
ret=$?
set -e
if [[ "$pr" == "[]" || "$ret" != "0" ]]
then
    pr="0"
    echo "$rdst: No PR"
else
    pr=$(echo $pr | jq '.[0].number')
    echo "$rdst: PR #$pr"
fi

# Write all the information to a run index file.
echo "$tests" | jq -s '{
    time: $ARGS.positional[0],
    id: ($ARGS.positional[1] | tonumber),
    attempt: ($ARGS.positional[2] | tonumber),
    branch: $ARGS.positional[3],
    commit: $ARGS.positional[4],
    fork: $ARGS.positional[5],
    author: $ARGS.positional[6],
    title: $ARGS.positional[7],
    pr: ($ARGS.positional[8] | tonumber),
    pipeline: $ARGS.positional[9],
    total: (. | length ),
    passed: (. | map(select(.status == 0)) | length ),
    failed_unstable: (. | map(select(.status == 1)) | length ),
    failed: (. | map(select(.status == 2)) | length ),
    tests: .
}' --args \
    "$time" \
    "$id" \
    "$attempt" \
    "$branch" \
    "$commit" \
    "$fork" \
    "$author" \
    "$title" \
    "$pr" \
    "$pipeline" \
    > "$rindex"

echo "$rdst: Done"