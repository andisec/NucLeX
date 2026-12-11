#!/bin/sh
set -eu
APP_NAME="NucLeX"
SOURCE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
INSTALL_DIR="$HOME/.local/share/NucLeX"
DESKTOP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] Python 3 belum terpasang. Jalankan: sudo apt install python3"
  exit 1
fi
if ! python3 -c 'import tkinter' >/dev/null 2>&1; then
  echo "[ERROR] Tkinter belum terpasang. Jalankan: sudo apt install python3-tk"
  exit 1
fi
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit("[ERROR] NucLeX v0.5.3 membutuhkan Python 3.10 atau lebih baru.")
PY

mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/assets" "$DESKTOP_DIR" "$ICON_DIR"
# Install only runtime files. Do not copy .git, tests, caches, or development docs.
for file in nuclex.py nuclex_analytics.py nuclex_ultimate.py run.sh; do
  cp "$SOURCE_DIR/$file" "$INSTALL_DIR/$file"
done
cp "$SOURCE_DIR/nuclex.svg" "$INSTALL_DIR/nuclex.svg"
cp "$SOURCE_DIR/assets/donate_qris.png" "$INSTALL_DIR/assets/donate_qris.png"
chmod +x "$INSTALL_DIR/nuclex.py" "$INSTALL_DIR/run.sh"
cp "$INSTALL_DIR/nuclex.svg" "$ICON_DIR/nuclex.svg"

ESCAPED_DIR=$(printf '%s' "$INSTALL_DIR" | sed 's/ /\\ /g')
cat > "$DESKTOP_DIR/NucLeX.desktop" <<EOF_DESKTOP
[Desktop Entry]
Version=1.0
Type=Application
Name=NucLeX
GenericName=Nuclei Automation Desktop
Comment=NucLeX desktop application for the local Nuclei CLI
Exec=/usr/bin/python3 ${ESCAPED_DIR}/nuclex.py
Icon=nuclex
Terminal=false
Categories=Security;Utility;
StartupNotify=true
EOF_DESKTOP
chmod 644 "$DESKTOP_DIR/NucLeX.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi

echo ""
echo "NucLeX v0.5.3 berhasil dipasang / diperbarui."
echo "Menu     : Applications → NucLeX"
echo "Aplikasi : $INSTALL_DIR/nuclex.py"
echo "Config   : $HOME/.config/nuclex"
echo "Reports  : $HOME/NucLeX/reports"
echo "Pastikan Nuclei CLI dan nuclei-templates tersedia."
echo ""
