#!/bin/sh
set -e
cd "$(dirname "$0")"
python3 tools/gen_artifacts.py
docker build -t black-october/patch-that-wasnt:1.0.0 .
