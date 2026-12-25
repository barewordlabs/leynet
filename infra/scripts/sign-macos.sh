#!/usr/bin/env bash
# Sign the macOS release programs and have Apple notarize them. Run this
# after the build and before package.py. Needs a Developer ID identity in the
# keychain and an App Store Connect API key:
#
#   SIGNING_IDENTITY   "Developer ID Application: NAME (TEAM)"
#   NOTARY_KEY         path to the .p8 key
#   NOTARY_KEY_ID      its key ID
#   NOTARY_ISSUER      its issuer ID
set -euo pipefail
folder=${1:?Expected the release folder of a macOS target}
: "${SIGNING_IDENTITY:?}" "${NOTARY_KEY:?}" "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER:?}"
files=("$folder"/leynet "$folder"/leynetd "$folder"/leynet-meet "$folder"/libleynet_ffi.dylib)
codesign --force --options runtime --timestamp --sign "$SIGNING_IDENTITY" "${files[@]}"
codesign --verify --strict --verbose=2 "${files[@]}"
upload=$(mktemp -d)
trap 'rm -rf "$upload"' EXIT
mkdir "$upload/leynet"
cp "${files[@]}" "$upload/leynet/"
ditto -c -k --keepParent "$upload/leynet" "$upload/leynet.zip"

credentials=(--key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER")
answer=$(xcrun notarytool submit "$upload/leynet.zip" --wait --output-format json "${credentials[@]}") || {
    echo "The programs could not be notarized: $answer" >&2
    exit 1
}
echo "$answer"
field() { python3 -c 'import json, sys; print(json.loads(sys.argv[1]).get(sys.argv[2], ""))' "$answer" "$1"; }
# notarytool also succeeds when Apple refuses the programs.
if [[ "$(field status)" != Accepted ]]; then
    echo "Apple did not accept the programs. Its reasons:" >&2
    xcrun notarytool log "$(field id)" "${credentials[@]}" >&2 || true
    exit 1
fi
