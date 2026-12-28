#!/usr/bin/env bash
# Build the XIAO ESP32-S3 dual-boot firmware in Docker.
#   ./build_xiao.sh             normal build        -> build/xiao
#   ./build_xiao.sh selftest    returns to MeshCore -> build/selftest
# Do NOT use "idf.py flash": it would replace MeshCore's bootloader.
set -euo pipefail
cd "$(dirname "$0")"
v="${1:-xiao}"
d="sdkconfig.defaults;sdkconfig.xiao_dualboot"
[ "$v" = selftest ] && d="$d;sdkconfig.selftest"
mkdir -p "build/$v"
exec docker run --rm -v "$PWD:/project" -w /project -u "$(id -u):$(id -g)" -e HOME=/tmp \
  espressif/idf:v6.1.1 idf.py -B "build/$v" -D SDKCONFIG="build/$v/sdkconfig" \
  -D SDKCONFIG_DEFAULTS="$d" build
