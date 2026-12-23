#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build --release -o sweep
# Opt-in PATH for existing mo and mole scripts. Never replace another install.
mkdir -p .blood/compat
for name in mo mole; do
    alias_path=".blood/compat/$name"
    if [[ ! -L "$alias_path" ]]; then ln -s ../../sweep "$alias_path"; fi
    test "$(readlink "$alias_path")" = ../../sweep
done
