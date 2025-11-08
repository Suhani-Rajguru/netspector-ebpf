# NetSpector eBPF

A lightweight network observability demo using eBPF concepts and a Flask dashboard.

## What it is
- Small set of eBPF C programs (tcp/dns/http) to illustrate kernel tracing.
- Python collector (supports real BCC or simulation fallback).
- Flask + SocketIO dashboard to show live stats and alerts.

## How to run (WSL-friendly)
1. Create virtualenv (optional):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
