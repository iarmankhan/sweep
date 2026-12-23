#!/usr/bin/env bash
# Package the exact executable that passed verification on this runner.
set -euo pipefail
version=$(awk -F'"' '/version:/ { print $2 }' package.blood)
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)
    target=macos-arm64
    codesign --verify ./sweep
    ;;
  Linux-aarch64) target=linux-arm64 ;;
  Linux-x86_64) target=linux-x86_64 ;;
  *) echo "Unsupported native target" >&2; exit 1 ;;
esac
name="sweep-$version-$target"
mkdir "$name"
cp sweep LICENSE README.md "$name/"
cp -R docs "$name/"
mkdir "$name/compat"
ln -s ../sweep "$name/compat/mo"
ln -s ../sweep "$name/compat/mole"
cp "$HOME/.blood/default/LICENSE" "$name/BLOOD-LICENSE"
cp "$HOME/.blood/default/"{THIRD-PARTY-NOTICES.md,UNICODE-LICENSE.txt} "$name/"
# Do not publish local account names, numeric IDs or macOS provenance.
python3 - "$name" <<'PYTHON'
import sys
import tarfile

def public_member(member):
    member.uid = member.gid = member.mtime = 0
    member.uname = member.gname = ""
    member.pax_headers = {}
    if member.isdir() or member.isfile():
        member.mode &= ~0o022
    return member

name = sys.argv[1]
with tarfile.open(name + ".tar.gz", "w:gz", format=tarfile.USTAR_FORMAT) as archive:
    archive.add(name, filter=public_member)
PYTHON
shasum -a 256 "$name.tar.gz" > "$name.sha256"
shasum -a 256 -c "$name.sha256"
