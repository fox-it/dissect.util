#!/usr/bin/env bash
#
# Generate the JCEKS keystores for tests/serialization/java/stream/test_jceks.py.
#
# Creates a keystore with two secret keys, which Java stores as serialized objects, and a private key, which it doesn't.
# The keystores are created by the keytool of the JDKs in the eclipse-temurin Docker images.
#
# Requires Docker, e.g.:
#
#     tests/_tools/serialization/java/stream/generate_jceks.sh
#
# By default the keystores are written to the jdk25/ and jdk8/ directories in tests/_data/serialization/java/stream/.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/../../../../_data/serialization/java/stream}"

# Usage: generate IMAGE OUTPUT_DIR
generate() {
    local image="$1" output="$2"

    mkdir -p "${output}"
    output="$(cd "${output}" && pwd)"
    # keytool adds keys to an existing keystore
    rm -f "${output}/keystore.jceks"

    docker run --rm --interactive --user "$(id -u):$(id -g)" --volume "${output}:/out" "${image}" sh -eu <<'SCRIPT'
java -version
store="-keystore /out/keystore.jceks -storetype JCEKS -storepass changeit -keypass changeit"
keytool -genseckey -alias aes -keyalg AES -keysize 256 ${store} </dev/null
keytool -genkeypair -alias rsa -keyalg RSA -keysize 2048 -dname CN=dissect ${store} </dev/null
keytool -genseckey -alias hmac -keyalg HmacSHA256 -keysize 256 ${store} </dev/null
SCRIPT
}

generate eclipse-temurin:25-jdk "${OUT_DIR}/jdk25"
generate eclipse-temurin:8-jdk "${OUT_DIR}/jdk8"
