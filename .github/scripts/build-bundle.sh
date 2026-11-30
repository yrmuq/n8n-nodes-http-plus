#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-app}"
mkdir -p "$OUT_DIR"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_DIR="$STAGE/@yrmuq/n8n-nodes-http-plus"
mkdir -p "$PKG_DIR"
cp -R dist README.md LICENSE package.json "$PKG_DIR/"
chmod -R a+rX "$STAGE/@yrmuq"

ARCHIVE="$OUT_DIR/n8n-nodes-http-plus.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGE" @yrmuq
(
  cd "$OUT_DIR"
  sha256sum "n8n-nodes-http-plus.tar.gz" > "n8n-nodes-http-plus.tar.gz.sha256"
)
ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
