#!/bin/bash
# Boucle de scan npm-scan : run de 5 min (mode GITHUB_ACTIONS=true = auto-shutdown),
# puis pause, puis relance. Evite l'accumulation de la pending queue.
cd /c/Users/alpha/npm-check
while true; do
  echo "=== $(date -u +%FT%TZ) run de scan (5 min max) ===" >> /c/Users/alpha/npm-scan.log
  GITHUB_ACTIONS=true node src/main.ts >> /c/Users/alpha/npm-scan.log 2>&1
  echo "=== $(date -u +%FT%TZ) run terminé, pause 60s ===" >> /c/Users/alpha/npm-scan.log
  sleep 60
done
