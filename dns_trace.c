// dns_trace.c
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <linux/udp.h>
#include <linux/ip.h>
#include <bcc/proto.h>

struct dns_event_t {
    u32 pid;
    u32 saddr;
    u32 daddr;
    char comm[TASK_COMM_LEN];
};
BPF_PERF_OUTPUT(dns_events);

int trace_udp_send(struct pt_regs *ctx, struct sock *sk) {
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    if (ntohs(dport) == 53) {
        struct dns_event_t event = {};
        event.pid = bpf_get_current_pid_tgid() >> 32;
        event.saddr = sk->__sk_common.skc_rcv_saddr;
        event.daddr = sk->__sk_common.skc_daddr;
        bpf_get_current_comm(&event.comm, sizeof(event.comm));
        dns_events.perf_submit(ctx, &event, sizeof(event));
    }
    return 0;
}
