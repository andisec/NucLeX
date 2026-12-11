#!/bin/sh
set -eu
rm -rf "$HOME/.local/share/NucLeX"
rm -f "$HOME/.local/share/applications/NucLeX.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/nuclex.svg"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi
echo "NucLeX dihapus. Konfigurasi dan laporan pengguna tetap disimpan."
