#!/usr/bin/env python3
"""
collector.py
- Attempts to load real BCC eBPF programs if available.
- If BCC/kernel support missing, it runs in simulation mode and emits synthetic events.
The analyzer module (analyzer.py) consumes events by reading the shared stats dict.
"""
import time
import threading
import random
import socket
import os

try:
    from bcc import BPF
    BCC_AVAILABLE = True
except Exception:
    BCC_AVAILABLE = False

from analyzer import update_stats

# Shared configuration
SIMULATE = not BCC_AVAILABLE or os.environ.get("NETSPECTOR_SIM") == "1"

def simulate_events():
    procs = ["curl", "python3", "chrome", "wget", "systemd-resolve"]
    while True:
        # Produce a random event every 0.5 - 2 seconds
        time.sleep(random.uniform(0.5, 2.0))
        proto = random.choice(["tcp", "dns", "http"])
        saddr = f"10.0.0.{random.randint(2,254)}"
        daddr = f"93.184.216.{random.randint(1,254)}"
        port = 53 if proto == "dns" else (80 if proto == "http" else random.randint(1024,65535))
        comm = random.choice(procs)
        # update_stats expects numeric addr. We'll pass dotted strings; analyzer will handle.
        update_stats(proto, saddr, daddr, port, comm)

def run_bpf_collector():
    # Minimal skeleton: attempts to attach BPF programs and read perf buffers
    # For simplicity this loads tcp_trace.c, dns_trace.c, http_trace.c from ebpf/ and attaches kprobes.
    try:
        bpf_tcp = BPF(src_file="ebpf/tcp_trace.c")
        bpf_dns = BPF(src_file="ebpf/dns_trace.c")
        bpf_http = BPF(src_file="ebpf/http_trace.c")
    except Exception as e:
        print("[collector] Failed to load BPF modules:", e)
        return False

    # Handlers (simple)
    def handle_tcp(cpu, data, size):
        evt = bpf_tcp["connect_events"].event(data)
        update_stats("tcp", evt.saddr, evt.daddr, evt.dport, evt.comm.decode('utf-8', 'replace'))

    def handle_dns(cpu, data, size):
        evt = bpf_dns["dns_events"].event(data)
        update_stats("dns", evt.saddr, evt.daddr, 53, evt.comm.decode('utf-8', 'replace'))

    def handle_http(cpu, data, size):
        evt = bpf_http["http_events"].event(data)
        update_stats("http", evt.saddr, evt.daddr, 80, evt.comm.decode('utf-8', 'replace'))

    try:
        bpf_tcp["connect_events"].open_perf_buffer(handle_tcp)
        bpf_dns["dns_events"].open_perf_buffer(handle_dns)
        bpf_http["http_events"].open_perf_buffer(handle_http)
        print("[collector] BPF perf buffers opened. Listening for events...")
        while True:
            bpf_tcp.perf_buffer_poll(timeout=100)
            bpf_dns.perf_buffer_poll(timeout=100)
            bpf_http.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        print("[collector] Interrupted.")
    except Exception as e:
        print("[collector] Error while polling perf buffers:", e)
    return True

if __name__ == "__main__":
    print("NetSpector Collector starting. BCC available:", BCC_AVAILABLE)
    if SIMULATE:
        print("Running in SIMULATION mode (no kernel eBPF).")
        simulate_events()
    else:
        ok = run_bpf_collector()
        if not ok:
            print("Switching to simulation fallback.")
            simulate_events()
