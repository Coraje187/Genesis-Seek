// SPDX-License-Identifier: Apache-2.0
// Genesis Seek CO-RE eBPF Behavioral Sensor (sched_process_exec + sys_enter_ptrace)
//
// Optional kernel-level telemetry probe for Linux hosts with BTF (/sys/kernel/btf/vmlinux).
// Build with: make -C ebpf

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct genesis_exec_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 event_type; // 1 = execve, 2 = ptrace
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} genesis_events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct genesis_exec_event *e = bpf_ringbuf_reserve(&genesis_events, sizeof(*e), 0);
    if (!e)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->event_type = 1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    struct genesis_exec_event *e = bpf_ringbuf_reserve(&genesis_events, sizeof(*e), 0);
    if (!e)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->event_type = 2;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}
