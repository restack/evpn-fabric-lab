#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source versions.env

docker build --network=none --build-arg HOST_BASE="$HOST_BASE" \
    --tag "$HOST_IMAGE" images/host
docker build --network=none --build-arg HOST_BASE="$HOST_BASE" \
    --build-arg FRR_BASE="$FRR_BASE" --tag "$FRR_IMAGE" images/frr
