#!/usr/bin/env bash
#
# Generate the V8 serialized values for tests/serialization/v8/.
#
# Runs the generators in this directory in Docker images:
#
#   - node.mjs on Node.js 26, the output of v8.serialize() and v8.Serializer
#   - chromium.mjs on Chromium 136 and 161 of the Playwright images, values that Chromium stored in IndexedDB.
#     Chromium 136 stores IndexedDB in LevelDB, Chromium 161 in SQLite.
#
# Requires Docker, e.g.:
#
#     tests/_tools/serialization/v8/generate.sh
#
# By default the values are written to tests/_data/serialization/v8/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/../../../_data/serialization/v8}"

# Usage: generate IMAGE OUTPUT_DIR COMMAND...
generate() {
    local image="$1" output="$2"
    shift 2

    mkdir -p "${output}"
    output="$(cd "${output}" && pwd)"

    docker run --rm --network none --user "$(id -u):$(id -g)" --env HOME=/tmp \
        --volume "${SCRIPT_DIR}:/src:ro" \
        --volume "${output}:/out" \
        "${image}" \
        "$@"
}

generate node:26.15.1 "${OUT_DIR}/node26" node --js-immutable-arraybuffer /src/node.mjs /out
generate mcr.microsoft.com/playwright:v1.52.0-noble "${OUT_DIR}/chromium136" node /src/chromium.mjs /out
generate mcr.microsoft.com/playwright:v1.66.1-noble "${OUT_DIR}/chromium161" node /src/chromium.mjs /out
