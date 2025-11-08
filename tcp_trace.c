// tcp_trace.c
// Simple illustrative eBPF program (BCC-style).
// NOTE: This code is for educational/demo purposes. It may require kernel headers and bcc to compile.

#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

struct connect_event_t {
    u32 pid;
    u32 saddr;
    u32 daddr;
    u16 dport;
    char comm[TASK_COMM_LEN];
};
BPF_PERF_OUTPUT(connect_events);

int trace_connect_entry(struct pt_regs *ctx, struct sock *sk) {
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    struct connect_event_t event = {};
    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.daddr = sk->__sk_common.skc_daddr;
    event.saddr = sk->__sk_common.skc_rcv_saddr;
    event.dport = ntohs(dport);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    connect_events.perf_submit(ctx, &event, sizeof(event));
    return 0;
}
