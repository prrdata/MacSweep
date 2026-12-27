#!/usr/bin/env bash
set -euo pipefail

# Builds and packages MacSweep.app locally inside ./build/<Debug|Release>/MacSweep.app
# Never invokes sudo and never installs to /Applications automatically.
# Usage: [CODESIGN_IDENTITY="Developer ID Application: ..."] ./Scripts/bundle_debug_app.sh [debug|release]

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

ICON_PATH="${PROJECT_ROOT}/Config/AppIcon.icns"
ICON_GENERATOR="${PROJECT_ROOT}/Scripts/generate_app_icon.swift"
if [[ ! -f "${ICON_PATH}" || "${ICON_GENERATOR}" -nt "${ICON_PATH}" ]]; then
    echo "==> Generating native macOS AppIcon.icns..."
    swift "${ICON_GENERATOR}" "${ICON_PATH}"
fi

echo "==> Building ${CONFIG} binary (product: MacSweep)..."
swift build --configuration "${CONFIG}" --product MacSweep

BIN_DIR="$(swift build --configuration "${CONFIG}" --show-bin-path)"
BIN_PATH="${BIN_DIR}/MacSweep"

if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: expected executable not found at ${BIN_PATH}" >&2
    exit 1
fi

BUILD_ROOT="${PROJECT_ROOT}/build"
APP_DIR="${BUILD_ROOT}/${CONFIG_CAP}/MacSweep.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
ENTITLEMENTS_PATH="${PROJECT_ROOT}/Config/SafeClean.entitlements"

echo "==> Assembling local app bundle at ${APP_DIR}..."
if [[ -z "${PROJECT_ROOT}" || "${PROJECT_ROOT}" == "/" || "${APP_DIR}" != "${BUILD_ROOT}/${CONFIG_CAP}/MacSweep.app" || "${APP_DIR}" == *".."* ]]; then
    echo "error: refusing to remove unexpected bundle path: ${APP_DIR}" >&2
    exit 1
fi
if [[ -L "${BUILD_ROOT}" || -L "${BUILD_ROOT}/${CONFIG_CAP}" || -L "${APP_DIR}" ]]; then
    echo "error: refusing to remove symlinked bundle path: ${APP_DIR}" >&2
    exit 1
fi
rm -rf "${APP_DIR}"
mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}"

cp "${BIN_PATH}" "${MACOS_DIR}/MacSweep"
chmod 755 "${MACOS_DIR}/MacSweep"
cp "${PROJECT_ROOT}/Config/Info.plist" "${CONTENTS_DIR}/Info.plist"
cp "${ICON_PATH}" "${RESOURCES_DIR}/AppIcon.icns"
printf 'APPL????' > "${CONTENTS_DIR}/PkgInfo"

echo "==> Validating Info.plist and SafeClean.entitlements..."
plutil -lint "${CONTENTS_DIR}/Info.plist"
plutil -lint "${ENTITLEMENTS_PATH}"

CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
CODESIGN_ARGS=(
    --force
    --sign "${CODESIGN_IDENTITY}"
    --entitlements "${ENTITLEMENTS_PATH}"
    --options runtime
)
if [[ "${CODESIGN_IDENTITY}" != "-" ]]; then
    CODESIGN_ARGS+=(--timestamp)
    echo "==> Code signing bundle with identity '${CODESIGN_IDENTITY}' (Hardened Runtime + secure timestamp)..."
else
    echo "==> Ad-hoc code signing bundle with minimal Hardened Runtime entitlements..."
fi

codesign "${CODESIGN_ARGS[@]}" "${APP_DIR}"

echo "==> Verifying bundle signature and embedded entitlements..."
codesign --verify --deep --strict --verbose=2 "${APP_DIR}"
codesign -d --entitlements - --xml "${APP_DIR}"

echo "==> Local ${CONFIG_CAP} bundle ready at: ${APP_DIR}"
