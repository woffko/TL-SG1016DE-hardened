#!/bin/sh
# Usage: callers.sh DECOMP PATTERN  -- list functions whose body matches PATTERN
awk -v pat="$2" '/^\/\/==== FUNC/{f=$3; next} $0 ~ pat {c[f]++} END{for (k in c) printf "%s (%d)\n", k, c[k]}' "$1" | sort
