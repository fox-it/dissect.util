#!/usr/bin/env bash
#
# Print the serialized values for tests/serialization/test_glib.py.
#
# The values are serialized in both byte orders by GLib itself, with its Python bindings (PyGObject).
#
# Requires Docker, e.g.:
#
#     tests/_tools/serialization/glib/generate.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

docker run --rm --volume "$PWD:/work:ro" --workdir /work fedora:45 sh -euc '
dnf install --assumeyes --quiet python3-gobject-base >&2
python3 generate.py
'
