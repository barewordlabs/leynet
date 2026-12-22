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
xcrun notarytool submit "$upload/leynet.zip" --wait \
    --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER"
