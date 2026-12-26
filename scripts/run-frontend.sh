#!/usr/bin/env bash
# Runs the Angular dev server on http://localhost:4200.
# API requests to /api are proxied to http://127.0.0.1:8080 (see frontend/proxy.conf.json).
# Usage: scripts/run-frontend.sh
set -euo pipefail

cd "$(dirname "$0")/../frontend"
if [ ! -d node_modules ]; then
  npm install
fi
exec npm start
