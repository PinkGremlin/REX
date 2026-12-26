#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec env BLOOD_CC="$root/tools/static-cc.sh" blood build --release -o "$root/build/rex" "$@"
