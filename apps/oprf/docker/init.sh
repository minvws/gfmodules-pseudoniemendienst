#!/usr/bin/env bash

set -e

APP_PATH="${FASTAPI_CONFIG_PATH:-app.conf}"

# where the default config file is coming from
APP_CONFIG_TEMPLATE_PATH="${APP_CONFIG_TEMPLATE_PATH:-app.conf.example}"

echo "➡️ Creating the configuration file"
if [ -e "$APP_PATH" ]; then
  echo "⚠️ Configuration file already exists. Skipping."
else
  cp "$APP_CONFIG_TEMPLATE_PATH" "$APP_PATH"
fi

OPRF_SECRET_KEY_PATH="${OPRF_SECRET_KEY_PATH:-secrets/oprf-server.key}"
mkdir -p "$(dirname "$OPRF_SECRET_KEY_PATH")"
if [ ! -s "$OPRF_SECRET_KEY_PATH" ]; then
  echo "➡️ Generating OPRF secret key"
  python app/generate_oprf_key.py >"$OPRF_SECRET_KEY_PATH"
else
  echo "⚠️ OPRF secret key already exists. Skipping."
fi

echo "Start main process"
exec python -m app.main
