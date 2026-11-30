#!/bin/sh
# Run in a new experiment copy; preserve any previous evidence.
set -eu
cd "$(dirname "$0")/.."
test "$(basename "$PWD")" = l3-0-exp
test ! -e tmp && test ! -e results.json || { echo 'Use an empty experiment copy.' >&2; exit 1; }
mkdir -p tmp/home
trap 'test ! -d tmp || python3 -c "import shutil; shutil.rmtree(\"tmp\")"' EXIT
export PYTHONDONTWRITEBYTECODE=1
python3 src/finalize.py --baseline
python3 src/fetch.py
sh src/build.sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout tmp/key.pem -out tmp/cert.pem -subj /CN=allow.example.invalid -addext subjectAltName=DNS:allow.example.invalid -days 1 2>tmp/openssl.log
python3 src/image.py
python3 src/inventory.py
for step in e1 e2 chain versions; do python3 src/measure.py "$step"; done
python3 src/finalize.py
