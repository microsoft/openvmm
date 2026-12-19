#!/bin/bash
set -e
dst="$1"

# Get the ISO8601 date with a Z to match the format used by github.
weekago=$(date -u -d "1 week ago" --iso-8601=seconds | sed 's/+00:00/Z/')

while read test
do
    # All elements of the array should have the same name, so just grab the
    # first one.
    name=$(echo $test | jq -r .[0].name)
    echo $name

    # Count the number of passed/failed/unstable instances of this test.
    # This is the same for all cases after the filter is applied.
    count='{
        name: $ARGS.positional[0],
        total: (. | length ),
        passed: (. | map(select(.status == 0)) | length ),
        failed_unstable: (. | map(select(.status == 1)) | length ),
        failed: (. | map(select(.status == 2)) | length ),
        runs: (. | map(del(.name)) | sort_by(.time) | reverse),
    }'
    last_week='.time > $ARGS.positional[1]'
    main_ci='.pipeline == "OpenVMM CI" and .branch == "main"'

    echo $test | jq "$count" --args "$name" > "$dst/tests/all/$name.json"

    echo $test | jq "map(select($last_week)) | $count" --args "$name" "$weekago" > "$dst/tests/week/$name.json"

    echo $test | jq "map(select($main_ci)) | $count" --args "$name" "$weekago" --args "$name" > "$dst/tests/main/$name.json"

    echo $test | jq "map(select($main_ci and $last_week)) | $count" --args "$name" "$weekago" > "$dst/tests/main_week/$name.json"

done < <( \
# Map all of the tests from every run into an array of arrays of tests, with one
# outer array per test name where each object contains context on the run it was
# a part of.
jq -s -c '
    map(
        . as $run |
        $run.tests |
        map(
            {
                job: .job,
                name: .name,
                status: .status,
                
                time: $run.time,
                id: $run.id,
                attempt: $run.attempt,
                branch: $run.branch,
                commit: $run.commit,
                fork: $run.fork,
                author: $run.author,
                title: $run.title,
                pr: $run.pr,
                pipeline: $run.pipeline,
            }
        )
    ) |
    add |
    group_by(.name) |
    .[]' \
    "$dst"/runs/*_*/index.json \
)

echo "Generating test summary"
jq -s 'map(del(.runs))' "$dst"/tests/all/*.json > "$dst/tests/all.json"
jq -s 'map(del(.runs))' "$dst"/tests/week/*.json > "$dst/tests/week.json"
jq -s 'map(del(.runs))' "$dst"/tests/main/*.json > "$dst/tests/main.json"
jq -s 'map(del(.runs))' "$dst"/tests/main_week/*.json > "$dst/tests/main_week.json"
