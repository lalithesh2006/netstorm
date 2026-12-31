# Linux eBPF & Capability Notes

NETSTORM detects kernel capabilities via `netstorm doctor`:

1. `/proc/sys/kernel/osrelease` — Linux kernel version.
2. `/sys/kernel/btf/vmlinux` — Kernel BTF availability required for CO-RE eBPF programs.
3. `/proc/self/status` (`CapEff`) — Checks `CAP_BPF`, `CAP_NET_ADMIN`, or root privileges.

When eBPF privileges are unavailable or on non-Linux hosts, NETSTORM cleanly falls back to user-space socket discovery and deterministic synthetic laboratories.
