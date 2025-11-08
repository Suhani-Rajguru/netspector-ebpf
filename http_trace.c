// http_trace.c
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>
#include <linux/tcp.h>

struct http_event_t {
    u32 pid;
    u32 saddr;
    u32 daddr;
    char comm[TASK_COMM_LEN];
};
BPF_PERF_OUTPUT(http_events);

int trace_http_send(struct pt_regs *ctx, struct sock *sk) {
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    if (ntohs(dport) == 80) {
        struct http_event_t event = {};
        event.pid = bpf_get_current_pid_tgid() >> 32;
        event.daddr = sk->__sk_common.skc_daddr;
        event.saddr = sk->__sk_common.skc_rcv_saddr;
        bpf_get_current_comm(&event.comm, sizeof(event.comm));
        http_events.perf_submit(ctx, &event, sizeof(event));
    }
    return 0;
}
