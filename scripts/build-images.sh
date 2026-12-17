#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source versions.env

build=(docker build --network=none --build-arg SOURCE_DATE_EPOCH=0 --build-arg HOST_BASE="$HOST_BASE")
"${build[@]}" --tag "$HOST_IMAGE" images/host
"${build[@]}" --build-arg FRR_BASE="$FRR_BASE" --tag "$FRR_IMAGE" images/frr
