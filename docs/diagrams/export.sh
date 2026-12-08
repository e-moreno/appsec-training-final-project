#!/bin/sh
# Re-export the diagrams after editing a .mmd file. Needs Node (npx) and Google Chrome.
#   sh docs/diagrams/export.sh
# CHROME can point at another Chrome or Chromium binary.
set -eu
cd "$(dirname "$0")"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
config="$(mktemp)"
trap 'rm -f "$config"' EXIT
printf '{"executablePath": "%s", "headless": "new"}\n' "$CHROME" > "$config"
for name in pipeline boundary; do
  PUPPETEER_SKIP_DOWNLOAD=true npx -y @mermaid-js/mermaid-cli@11 -p "$config" -i "$name.mmd" -o "$name.svg" -b white
  PUPPETEER_SKIP_DOWNLOAD=true npx -y @mermaid-js/mermaid-cli@11 -p "$config" -i "$name.mmd" -o "$name.png" -b white -s 3
done
