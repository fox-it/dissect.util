#!/usr/bin/env bash
#
# Generate the Java serialization streams for tests/serialization/java/stream/.
#
# Compiles and runs the generators in this directory with the JDKs of the eclipse-temurin Docker images:
#
#   - Generate.java on Java 25 and on Java 8 (so it must stay compatible with Java 8)
#   - GenerateModern.java, with features that Java 8 doesn't have, on Java 25 only
#
# Requires Docker, e.g.:
#
#     tests/_tools/serialization/java/stream/generate.sh
#
# By default the streams are written to tests/_data/serialization/java/stream/jdk25/ and tests/_data/serialization/java/stream/jdk8/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/../../../../_data/serialization/java/stream}"

# Usage: generate IMAGE OUTPUT_DIR "SOURCES..." "MAIN_CLASSES..."
generate() {
    local image="$1" output="$2" sources="$3" classes="$4"

    mkdir -p "${output}"
    output="$(cd "${output}" && pwd)"

    docker run --rm --user "$(id -u):$(id -g)" \
        --volume "${SCRIPT_DIR}:/src:ro" \
        --volume "${output}:/out" \
        "${image}" \
        sh -c "java -version && mkdir -p /tmp/classes && javac -nowarn -encoding UTF-8 -d /tmp/classes ${sources} && for class in ${classes}; do java -cp /tmp/classes \${class} /out; done"
}

generate eclipse-temurin:25-jdk "${OUT_DIR}/jdk25" "/src/Generate.java /src/GenerateModern.java" "testdata.Generate testdata.GenerateModern"
generate eclipse-temurin:8-jdk "${OUT_DIR}/jdk8" "/src/Generate.java" "testdata.Generate"
