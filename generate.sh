#!/bin/sh
# Usage: ./generate.sh [project-relative YAML] [output prefix] [generator options...]
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

spec=${1:-examples/exercise_specification.yaml}
if [ "$#" -gt 0 ]; then shift; fi
output=${1:-exercise}
if [ "$#" -gt 0 ]; then shift; fi

case "$spec" in
    /*|..|../*|*/../*|*/..)
        echo "Il file YAML deve avere un percorso relativo alla cartella del progetto." >&2
        exit 1 ;;
esac
if [ ! -f "$spec" ]; then
    echo "File YAML non trovato: $spec" >&2
    exit 1
fi

# Preserve ownership of generated files on Linux as well as Docker Desktop.
export LOCAL_UID="$(id -u)"
export LOCAL_GID="$(id -g)"
mkdir -p out
exec docker compose run --rm generator -f "/inputs/$spec" -o "$output" "$@"
