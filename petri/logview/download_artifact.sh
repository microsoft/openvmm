#!/bin/bash

set -e

# arguments
artifact="$1" # JSON object containing artifact information below.
rdst="$2" # Path to the run where the artifact should be extracted.
tmp="$3" # Temporary directory to store artifact zip files.

atime=$(echo $artifact | jq -r .time)
aid=$(echo $artifact | jq -r .id)
name=$(echo $artifact | jq -r .name)
url=$(echo $artifact | jq -r .url)

adst="$rdst/$name"
zdst="$tmp/$aid.zip"

echo "$adst: Downloading artifact $aid $name ($atime)"

# Skip if the destination directory exists and is not empty.
if [ ! -d "$adst" ] || [ -z "$( ls -A "$adst" )" ]
then
    ret="0"
    failure_output="we should never see this"
    
    # Skip downloading the artifact if 
    if [ ! -f "$zdst" ]
    then
        echo "$adst: Downloading $url to $zdst"
        
        # Allow failures here and retry below. Save the error output.
        # Error 503 is common.
        set +e
        failure_output=$(gh api "$url" > "$zdst" 2>&1)
        ret=$?
        set -e
    else
        echo "$adst: $zdst already exists" 
    fi
    
    echo "$adst: Extracting $zdst to $adst"
    mkdir -p "$adst"
    cd "$adst"
    
    # Exclude dmp files here, we will separately extract them while retaining
    # compression. Only attempt to extract the zip if we didn't just fail to
    # download it above.
    if [ $ret -eq 0 ]
    then
        # This may fail if the above zip is corrupted, so allow failures here
        # and retry below. Redirect output on success to silence logs about
        # no *.dmp files found.
        set +e
        failure_output=$(unzip -q "$zdst" -x '*.dmp' -o 2>&1)
        ret=$?
        set -e
    fi

    # Retry download and extract, this time enforcing exit on fail with all logs
    # printed to the terminal.
    if [ $ret -ne 0 ]
    then
        echo "$adst: Failed to download $zdst: $failure_output"
        echo "$adst: Retry downloading $url to $zdst"
        gh api "$url" > "$zdst"
        echo "$adst: Retry extracting $zdst to $adst"
        unzip -q "$zdst" -x '*.dmp' -o
    fi

    # Extract dump files to individual zip files, since they often have large
    # compression ratios and aren't viewable online.
    while read dmpfile
    do
        zip "$zdst" "$dmpfile" --copy --out "$dmpfile.zip"
    # Silence logs about *.dmp not found
    done < <(zipinfo -1 "$zdst" '*.dmp' 2> /dev/null)

    # if everything succeeds, delete the zip file
    rm "$zdst"

else
    echo "$adst: Extracted artifact already exists"
fi