#!/bin/sh
# Assemble the hosted explorer: only the files it needs, plus a snapshot of a registry.
# Usage: deploy/vercel/build.sh OUT_DIR [REGISTRY_DB]    then: vercel deploy --prod --cwd OUT_DIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:?usage: build.sh OUT_DIR [REGISTRY_DB]}
db=${2:-$root/bittefy.db}
[ -f "$db" ] || { echo "no registry at $db (run: bittefy scan, bittefy demo seed)" >&2; exit 1; }
[ ! -e "$out/lib" ] || { echo "$out already holds a build; use a new directory" >&2; exit 1; }
mkdir -p "$out/lib"
(cd "$root/src" && tar --exclude __pycache__ -cf - bittefy) | tar -xf - -C "$out/lib"
cp "$here/server.py" "$here/requirements.txt" "$out/"
echo 3.12 > "$out/.python-version"
sqlite3 "$db" ".backup '$out/snapshot.sqlite'"
echo "ready: $out"
