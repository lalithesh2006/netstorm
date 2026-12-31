use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub ebpf_supported_os: bool,
    pub btf_available: bool,
    pub privileged_or_cap_bpf: bool,
    pub proc_net_available: bool,
    pub recommended_mode: String,
    pub notes: Vec<String>,
}

pub fn inspect_capabilities() -> CapabilityReport {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let mut notes = Vec::new();

    if cfg!(target_os = "linux") {
        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|_| "unknown".into(), |s| s.trim().to_string());
        let btf_available = Path::new("/sys/kernel/btf/vmlinux").exists();
        let proc_net_available = Path::new("/proc/net/tcp").exists();
        let privileged = check_linux_bpf_capability();

        let recommended_mode = if btf_available && privileged {
            "Linux eBPF (Aya-capable) + /proc discovery".to_string()
        } else if proc_net_available {
            notes.push("Running without CAP_BPF/root; user-space /proc socket discovery active.".into());
            if !btf_available {
                notes.push("/sys/kernel/btf/vmlinux not found; CO-RE eBPF programs require kernel BTF.".into());
            }
            "Linux User-Space (/proc/net + /proc/<pid>/fd)".to_string()
        } else {
            "Synthetic Demo Mode".to_string()
        };

        notes.push("Encrypted DNS (DoH/DoT) hides query payloads from metadata-only collectors.".into());

        CapabilityReport {
            os,
            arch,
            kernel_release,
            ebpf_supported_os: true,
            btf_available,
            privileged_or_cap_bpf: privileged,
            proc_net_available,
            recommended_mode,
            notes,
        }
    } else if cfg!(target_os = "windows") {
        notes.push("eBPF is Linux-specific; Windows uses user-space socket and process discovery.".into());
        notes.push("Full kernel TCP RTT and cgroup tracing require Linux with BTF + CAP_BPF.".into());
        notes.push("Synthetic demo scenarios work identically across all platforms.".into());

        CapabilityReport {
            os,
            arch,
            kernel_release: "Windows User-Space".into(),
            ebpf_supported_os: false,
            btf_available: false,
            privileged_or_cap_bpf: false,
            proc_net_available: false,
            recommended_mode: "Windows User-Space Discovery (netstat/tasklist) + Synthetic Lab".into(),
            notes,
        }
    } else {
        notes.push("eBPF is Linux-specific; using user-space discovery and synthetic telemetry.".into());
        CapabilityReport {
            os,
            arch,
            kernel_release: "Non-Linux".into(),
            ebpf_supported_os: false,
            btf_available: false,
            privileged_or_cap_bpf: false,
            proc_net_available: false,
            recommended_mode: "User-Space Discovery + Synthetic Lab".into(),
            notes,
        }
    }
}

fn check_linux_bpf_capability() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let mut is_root = false;
    let mut has_cap_bpf_or_admin = false;

    for line in status.lines() {
        if line
            .strip_prefix("Uid:")
            .and_then(|rest| rest.split_whitespace().next())
            == Some("0")
        {
            is_root = true;
        }
        let cap_mask = line
            .strip_prefix("CapEff:")
            .and_then(|rest| u64::from_str_radix(rest.trim(), 16).ok());
        if let Some(mask) = cap_mask {
            let cap_net_admin = 1u64 << 12;
            let cap_sys_admin = 1u64 << 21;
            let cap_bpf = 1u64 << 39;
            if (mask & (cap_net_admin | cap_sys_admin | cap_bpf)) != 0 {
                has_cap_bpf_or_admin = true;
            }
        }
    }

    is_root || has_cap_bpf_or_admin
}
