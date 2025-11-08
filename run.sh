#!/bin/bash
# run.sh - start the collector (background) and the dashboard
set -e
# Activate venv if available
if [ -f venv/bin/activate ]; then
  source venv/bin/activate
fi

# Start collector (use nohup so dashboard can run in foreground)
echo "Starting collector (background)"
python3 user/collector.py &

sleep 1
echo "Starting dashboard (http://localhost:5000)"
python3 user/dashboard.py
