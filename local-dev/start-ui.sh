#!/bin/bash
# Starts the Awgment test console on http://localhost:3000 (needs docker compose up -d + ./run-app.sh).
cd "$(dirname "$0")/ui" && exec python3 -I server.py
