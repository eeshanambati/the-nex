#!/bin/bash
# Builds target/macos/NexWard.app (the standalone NexWard app, ad-hoc signed) and the
# drag-to-Applications NexWard.dmg. Same steps as build_dmg.sh, for nexward-gui only.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build_nexward_dmg.sh must run on macOS" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/target/macos"
APP="${OUT}/NexWard.app"
STAGE="${OUT}/nexward-dmg"
DMG="${OUT}/NexWard.dmg"
ICONS="${ROOT}/crates/nexward-gui/icons"
CRATE_PLIST="${ROOT}/crates/nexward-gui/Info.plist"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "${ROOT}/Cargo.toml" | head -n 1)"

cd "${ROOT}"
mkdir -p "${OUT}"

if [[ -z "${VERSION}" ]]; then
  echo "could not read the version from Cargo.toml" >&2
  exit 1
fi

if [[ ! -f "${ICONS}/icon.icns" ]]; then
  echo "==> Generating icons"
  python3 scripts/gen_icons.py --variant nexward
fi

# The page's 3D viewer and sign recogniser are embedded at build time from ui/nexward/vendor.
if [[ ! -d "${ROOT}/ui/nexward/vendor" ]]; then
  echo "warning: ui/nexward/vendor is missing; run 'python3 scripts/fetch_vision_models.py' first," >&2
  echo "         or the app's 3D viewer and hand-sign check will not load." >&2
fi

# Paths of a person's computer (with the account name) stay out of the program; GitHub's have none.
# Same link trick as build_dmg.sh (Tauri writes its own folder in whatever the flags say).
SRC="${ROOT}"
if [[ -z "${GITHUB_ACTIONS:-}" ]]; then
  SRC="/tmp/the-nex-src-${UID}"
  ln -sfn "${ROOT}" "${SRC}"
  trap 'rm -f "${SRC}"' EXIT
  export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${ROOT}=/the-nex"$'\x1f'"--remap-path-prefix=${HOME}=/home"
fi
# The whole workspace, as build_dmg.sh does: the same features, so after it this is a no-op.
echo "==> cargo build --release --workspace"
cargo build --release --locked --workspace --manifest-path "${SRC}/Cargo.toml"

echo "==> Assembling ${APP} (version ${VERSION})"
rm -rf "${APP}" "${STAGE}" "${DMG}"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"

# Info.plist: the crate's own (it carries the camera reason) plus the bundle keys.
PLIST="${APP}/Contents/Info.plist"
cp "${CRATE_PLIST}" "${PLIST}"
plutil -replace CFBundleDevelopmentRegion -string en "${PLIST}"
plutil -replace CFBundleDisplayName -string NexWard "${PLIST}"
plutil -replace CFBundleExecutable -string nexward-gui "${PLIST}"
plutil -replace CFBundleIconFile -string icon "${PLIST}"
plutil -replace CFBundleIdentifier -string com.thenex.nexward "${PLIST}"
plutil -replace CFBundleInfoDictionaryVersion -string 6.0 "${PLIST}"
plutil -replace CFBundleName -string NexWard "${PLIST}"
plutil -replace CFBundlePackageType -string APPL "${PLIST}"
plutil -replace CFBundleShortVersionString -string "${VERSION}" "${PLIST}"
plutil -replace CFBundleVersion -string "${VERSION}" "${PLIST}"
plutil -replace LSMinimumSystemVersion -string 11.0 "${PLIST}"
plutil -replace NSHighResolutionCapable -bool YES "${PLIST}"
plutil -replace NSHumanReadableCopyright -string "NexWard, part of The Nex" "${PLIST}"
plutil -extract NSCameraUsageDescription raw "${PLIST}" > /dev/null
plutil -lint "${PLIST}"

cp "${ROOT}/target/release/nexward-gui" "${APP}/Contents/MacOS/nexward-gui"
cp "${ICONS}/icon.icns" "${APP}/Contents/Resources/icon.icns"
chmod 755 "${APP}/Contents/MacOS/nexward-gui"
chmod 644 "${PLIST}" "${APP}/Contents/Resources/icon.icns"

echo "==> Ad-hoc signing"
codesign --force --deep --sign - "${APP}"
codesign --verify --deep --strict "${APP}"

echo "==> Building ${DMG}"
mkdir -p "${STAGE}"
cp -R "${APP}" "${STAGE}/"
ln -s /Applications "${STAGE}/Applications"
hdiutil create -volname "NexWard" -srcfolder "${STAGE}" -ov -format UDZO "${DMG}"
rm -rf "${STAGE}"
echo "Built ${DMG}"
