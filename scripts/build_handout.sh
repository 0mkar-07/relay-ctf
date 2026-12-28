#!/usr/bin/env bash
set -euo pipefail

docker build --target handout --output dist .
mkdir -p public
chmod 755 dist/radio
tar -czf public/radio.tar.gz -C dist radio
echo "Packaged public/radio.tar.gz"
