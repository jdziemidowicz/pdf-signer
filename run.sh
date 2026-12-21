#!/bin/sh
# Run from the source tree (development). Creates .venv on first use.
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv --system-site-packages .venv
  .venv/bin/pip install -r requirements.txt
fi
exec .venv/bin/python -m pdfsigner "$@"
