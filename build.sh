#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(grep -E '^version=' "$ROOT_DIR/module/module.prop" | cut -d= -f2)"
DIST_DIR="$ROOT_DIR/dist"
OUT_ZIP="$DIST_DIR/flyksu-${VERSION}-arm64.zip"

echo "[1/4] Running unit tests on host..."
env -u CARGO_BUILD_TARGET cargo test --manifest-path "$ROOT_DIR/Cargo.toml"

echo "[2/4] Building release binary (16KB page-size aligned for Android 15/16+)..."
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${ROOT_DIR}=/src --remap-path-prefix=${HOME}=/home -C link-arg=-Wl,-z,max-page-size=16384"
TARGET_ARG=()
BIN_PATH="$ROOT_DIR/target/release/flyksu"
if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
  TARGET_ARG=(--target "$CARGO_BUILD_TARGET")
  BIN_PATH="$ROOT_DIR/target/$CARGO_BUILD_TARGET/release/flyksu"
fi
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" "${TARGET_ARG[@]}"

if [ ! -f "$BIN_PATH" ]; then
  echo "ERROR: built binary not found at $BIN_PATH" >&2
  exit 1
fi

echo "[3/4] Inspecting ELF linkage & 16KB LOAD alignment..."
if command -v readelf >/dev/null 2>&1; then
  NEEDED="$(readelf -d "$BIN_PATH" | grep NEEDED || true)"
  echo "$NEEDED"
  if echo "$NEEDED" | grep -Eq 'termux|libandroid-execinfo|libc\+\+_shared'; then
    echo "ERROR: binary depends on non-system Termux library!" >&2
    exit 1
  fi
  readelf -lW "$BIN_PATH" | grep -E '^\s*LOAD' || true
fi

echo "[4/4] Packaging KernelSU zip..."
mkdir -p "$ROOT_DIR/module/bin" "$DIST_DIR"
cp "$BIN_PATH" "$ROOT_DIR/module/bin/flyksu"
chmod 0755 "$ROOT_DIR/module/bin/flyksu"
chmod 0755 "$ROOT_DIR/module/"*.sh "$ROOT_DIR/module/META-INF/com/google/android/update-binary"

rm -f "$OUT_ZIP" "$OUT_ZIP.sha256"
(
  cd "$ROOT_DIR/module"
  zip -r9 "$OUT_ZIP" . -x '*.DS_Store'
)
(
  cd "$DIST_DIR"
  sha256sum "$(basename "$OUT_ZIP")" > "$(basename "$OUT_ZIP").sha256"
)

ls -lh "$ROOT_DIR/module/bin/flyksu" "$OUT_ZIP" "$OUT_ZIP.sha256"
echo "Done: $OUT_ZIP"
