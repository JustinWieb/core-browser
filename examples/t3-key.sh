#!/usr/bin/env bash
# Run once from the checkout after sourcing examples/local.sh.
set -euo pipefail
umask 077
: "${FB_STATE:?Source examples/local.sh first}"
: "${FB_ENGINE:?Source examples/local.sh first}"
folder="$HOME/.config/core-browser"
dest="$folder/core-browser-t3.env"
mkdir -p "$folder"
if [[ -e "$dest" || -L "$dest" ]]; then
    echo "A configuration already exists at $dest. Leaving it alone." >&2
    exit 1
fi
key=$(python service/service.py key t3)
set -C
printf 'CORE_BROWSER_URL=http://127.0.0.1:8792\nCORE_BROWSER_KEY=%s\n' "$key" > "$dest"
echo "Saved the T3 client settings in $dest"
