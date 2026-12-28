#!/usr/bin/env bash
# Build the XIAO ESP32-S3 firmware in Docker -> build/xiao
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/xiao
exec docker run --rm -v "$PWD:/project" -w /project -u "$(id -u):$(id -g)" -e HOME=/tmp \
  espressif/idf:v6.1.1 idf.py -B build/xiao -D SDKCONFIG=build/xiao/sdkconfig \
  -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.xiao" build
