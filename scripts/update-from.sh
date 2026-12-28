#!/usr/bin/env bash
# The releases from which the release workflow tests the update to a new one, as a JSON list of tags: the newest stable
# release before it, which most servers have, and the newest pre-release between the two, when there is one. With no
# release before it, the list holds one empty tag: a new installation is tested alone.
# Standard input is one release a line: its tag, and true when it is a pre-release or false.
#   update-from.sh vX.Y.Z[-SUFFIX] < releases
set -Eeuo pipefail
tag=${1:?'Usage: update-from.sh vX.Y.Z[-SUFFIX] < releases'}

# sort -V puts "~" before everything, even the end of the line, so v1.1.0~rc.1 comes before v1.1.0, and "-" would come after.
{ cat; printf '%s this\n' "$tag"; } | sed 's/-/~/' | sort -V -k1,1 | awk -v tag="$tag" '
    BEGIN {sub(/-/, "~", tag)}
    $1 == tag {exit}
    $2 == "false" {stable = $1; candidate = ""}
    $2 == "true" {candidate = $1}
    END {
        list = "\"" stable "\""
        if (candidate != "") list = (stable == "" ? "" : list ",") "\"" candidate "\""
        gsub(/~/, "-", list)
        print "[" list "]"
    }'
