#!/usr/bin/env bash
set -euo pipefail

RCLONE_VERSION="1.72.1"
RCLONE_URL="https://downloads.rclone.org/v${RCLONE_VERSION}/rclone-v${RCLONE_VERSION}-windows-amd64.zip"
EMOJI_FONT_URL="https://github.com/googlefonts/noto-emoji/raw/refs/heads/main/fonts/NotoColorEmoji-noflags.ttf"
EMOJI_FONT_NAME="NotoColorEmoji-noflags.ttf"

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

curl -L -s "$RCLONE_URL" -o "$WORK_DIR/rclone.zip"
# El zip de rclone se abre con PowerShell (Expand-Archive), que está en cualquier Windows, y no con `unzip`: con la imagen
# de runners 20261207 de GitHub, `unzip` dejó de encontrarse desde Git Bash (con la 20261129 sí) y la compilación falló.
# PowerShell no entiende las rutas de Git Bash (/tmp/...): `cygpath -w` las pasa a formato Windows.
EXTRACT_DIR="$WORK_DIR/rclone-extraido"
powershell.exe -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -w "$WORK_DIR/rclone.zip")' -DestinationPath '$(cygpath -w "$EXTRACT_DIR")' -Force"
cp "$EXTRACT_DIR"/*/rclone.exe "$WORK_DIR/rclone.exe"

curl -L -s "$EMOJI_FONT_URL" -o "$WORK_DIR/$EMOJI_FONT_NAME"

mkdir -p ./assets/bin
mkdir -p ./assets/fonts
cp "$WORK_DIR/rclone.exe" ./assets/bin/rclone.exe
cp "$WORK_DIR/$EMOJI_FONT_NAME" ./assets/fonts/$EMOJI_FONT_NAME

echo "rclone v${RCLONE_VERSION} descargado en ./assets/bin/rclone.exe"
echo "NotoColorEmoji (noflags) descargado en ./assets/fonts/$EMOJI_FONT_NAME"