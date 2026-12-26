#!/usr/bin/env bash
set -euo pipefail

# Builds and packages MacSweep.app locally inside ./build/<Debug|Release>/MacSweep.app
# Never invokes sudo and never installs to /Applications automatically.
# Usage: ./Scripts/bundle_debug_app.sh [debug|release]

CONFIG="${1:-debug}"
if [[ "${CONFIG}" != "debug" && "${CONFIG}" != "release" ]]; then
    echo "Usage: $0 [debug|release]" >&2
    exit 1
fi

CONFIG_CAP="$([[ "${CONFIG}" == "release" ]] && echo "Release" || echo "Debug")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -z "${DEVELOPER_DIR:-}" && -d "/Applications/Xcode.app/Contents/Developer" ]]; then
    export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
fi

cd "${PROJECT_ROOT}"

if [[ ! -f "${PROJECT_ROOT}/Config/AppIcon.icns" ]]; then
    echo "==> Generating native macOS AppIcon.icns..."
    swift "${PROJECT_ROOT}/Scripts/generate_app_icon.swift" "${PROJECT_ROOT}/Config/AppIcon.icns"
fi

echo "==> Building ${CONFIG} binary (product: MacSweep)..."
swift build --configuration "${CONFIG}" --product MacSweep

BIN_DIR="$(swift build --configuration "${CONFIG}" --show-bin-path)"
BIN_PATH="${BIN_DIR}/MacSweep"

if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: expected executable not found at ${BIN_PATH}" >&2
    exit 1
fi

APP_DIR="${PROJECT_ROOT}/build/${CONFIG_CAP}/MacSweep.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

echo "==> Assembling local app bundle at ${APP_DIR}..."
rm -rf "${APP_DIR}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${BIN_PATH}" "${MACOS_DIR}/MacSweep"
chmod 755 "${MACOS_DIR}/MacSweep"
cp "${PROJECT_ROOT}/Config/Info.plist" "${CONTENTS_DIR}/Info.plist"
cp "${PROJECT_ROOT}/Config/AppIcon.icns" "${RESOURCES_DIR}/AppIcon.icns"
printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

echo "==> Validating Info.plist..."
plutil -lint "${CONTENTS_DIR}/Info.plist"

echo "==> Ad-hoc code signing bundle with minimal Hardened Runtime entitlements..."
codesign \
    --force \
    --sign - \
    --entitlements "${PROJECT_ROOT}/Config/SafeClean.entitlements" \
    --options runtime \
    "${APP_DIR}"

echo "==> Verifying bundle signature and embedded entitlements..."
codesign --verify --deep --strict --verbose=2 "${APP_DIR}"
codesign -d --entitlements - --xml "${APP_DIR}"

echo "==> Local ${CONFIG_CAP} bundle ready at: ${APP_DIR}"
