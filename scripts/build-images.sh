#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source versions.env

build=(docker build --network=none --build-arg SOURCE_DATE_EPOCH=0 --build-arg HOST_BASE="$HOST_BASE")
"${build[@]}" --tag "$HOST_IMAGE" images/host
"${build[@]}" --build-arg FRR_BASE="$FRR_BASE" --tag "$FRR_IMAGE" images/frr

if [[ ${LAB:-} == 06-evpn-multihoming ]]; then
    docker build --build-arg SOURCE_DATE_EPOCH=0 --build-arg FRR_IMAGE="$FRR_IMAGE" \
        --build-arg FRR_SOURCE="$FRR_SOURCE" --build-arg FRR_SOURCE_SHA256="$FRR_SOURCE_SHA256" \
        --build-arg IPROUTE2_SOURCE="$IPROUTE2_SOURCE" --build-arg IPROUTE2_SOURCE_SHA256="$IPROUTE2_SOURCE_SHA256" \
        --tag "$FRR_MH_IMAGE" images/frr-mh
fi
