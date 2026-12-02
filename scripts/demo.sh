#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> building the jar"
./gradlew bootJar --no-daemon

echo "==> starting compose"
docker compose up -d --build --wait

echo "==> replaying the credential-stuffing-to-payout-fraud attack scenario"
python3 scripts/demo.py
