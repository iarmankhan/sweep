#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build --release -o sweep
