#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "$0")/.." && pwd)"
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$HOME/Downloads/ghidra_12.2_PUBLIC}"
exec "$GHIDRA_INSTALL_DIR/support/gradle/gradlew" -p "$project_dir/java" --no-daemon buildExtension "$@"
