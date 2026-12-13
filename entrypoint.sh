#!/bin/sh
set -eu
# Render injects $PORT; front.py binds it. Everything else is loopback.
exec python3 /app/supervisor.py
