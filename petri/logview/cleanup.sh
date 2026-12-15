#!/bin/bash
# Keep data for only the newest 250 CI and PR runs.
# Delete the logs for older runs, retaining the metadata.

set -e

dst="/media/temp/openvmm"

max=250
ci_count=0
pr_count=0
ci_deleted=0
pr_deleted=0

while read run
do
    time=$(echo $run | jq -r .time)
    id=$(echo $run | jq -r .id)
    attempt=$(echo $run | jq -r .attempt)
    pipeline=$(echo $run | jq -r .pipeline)

    rdst="$dst/runs/${id}_$attempt"

    set +e
    compgen -G "$rdst/*-vmm-tests-logs" > /dev/null
    ret=$?
    set -e

    if [ "$pipeline" == "OpenVMM CI" ]
    then
        if [ $ci_count -ge $max ]
        then
            if [ $ret -eq 0 ]
            then
                echo "Deleting CI run $rdst ($time)"
                rm -r "$rdst/"*-vmm-tests-logs
            fi
            ci_deleted=$((ci_deleted + 1))
        else
            ci_count=$((ci_count + 1))
        fi
    else
        if [ $pr_count -ge $max ]
        then
            if [ $ret -eq 0 ]
            then
                echo "Deleting PR run $rdst ($time)"
                rm -r "$rdst/"*-vmm-tests-logs
            fi
            pr_deleted=$((pr_deleted + 1))
        else
            pr_count=$((pr_count + 1))
        fi
    fi
    
done < <(jq -c '.[]' "$dst/runs/index.json")

echo "CI $ci_count ($ci_deleted deleted) PR $pr_count ($pr_deleted deleted)"