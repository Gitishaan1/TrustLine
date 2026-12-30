#!/usr/bin/env bash
RUN="$(cd "$(dirname "$0")" && pwd)/.run"
for f in "$RUN"/*.pid; do [[ -f "$f" ]] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
echo "lab stopped"
