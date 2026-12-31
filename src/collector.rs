use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;

use crate::model::{
    infer_service_from_port, ConnectionRecord, ConnectionState, NetworkInterfaceInfo, Protocol,
};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn discover_interfaces() -> Result<Vec<NetworkInterfaceInfo>> {
    if cfg!(target_os = "linux") {
        return Ok(parse_linux_proc_net_dev(
            &std::fs::read_to_string("/proc/net/dev").unwrap_or_default(),
        ));
    }

    let win_out = if cfg!(target_os = "windows") {
        Command::new("netstat").arg("-e").output().ok()
    } else {
        None
    };
    if let Some(o) = win_out {
        let text = String::from_utf8_lossy(&o.stdout);
        let (rx, tx) = parse_windows_netstat_e(&text);
        return Ok(vec![NetworkInterfaceInfo {
            name: "default-interface".into(),
            addresses: vec!["127.0.0.1".into()],
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            up: true,
        }]);
    }

    Ok(vec![NetworkInterfaceInfo {
        name: "lo0".into(),
        addresses: vec!["127.0.0.1".into(), "::1".into()],
        rx_bytes: 0,
        tx_bytes: 0,
        rx_packets: 0,
        tx_packets: 0,
        up: true,
    }])
}

pub fn discover_live_connections(pid_filter: Option<u32>) -> Result<Vec<ConnectionRecord>> {
    let ts = now_ms();
    let mut records = if cfg!(target_os = "linux") {
        collect_linux_connections(ts)
    } else if cfg!(target_os = "windows") {
        collect_windows_connections(ts)
    } else {
        Vec::new()
    };

    if let Some(pid) = pid_filter {
        records.retain(|r| r.pid == Some(pid));
    }

    Ok(records)
}

pub fn parse_linux_proc_net_dev(raw: &str) -> Vec<NetworkInterfaceInfo> {
    let mut out = Vec::new();
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let rx_bytes = cols[0].parse::<u64>().unwrap_or(0);
        let rx_packets = cols[1].parse::<u64>().unwrap_or(0);
        let tx_bytes = cols[8].parse::<u64>().unwrap_or(0);
        let tx_packets = cols[9].parse::<u64>().unwrap_or(0);
        let name = iface.trim().to_string();
        let addresses = if name == "lo" {
            vec!["127.0.0.1".into(), "::1".into()]
        } else {
            Vec::new()
        };
        out.push(NetworkInterfaceInfo {
            name,
            addresses,
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            up: true,
        });
    }
    out
}

pub fn decode_proc_ipv4(hex_addr: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if ip_hex.len() == 8 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_le_bytes());
        return Some((ip.to_string(), port));
    }
    if ip_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for chunk_idx in 0..4 {
            let word = u32::from_str_radix(&ip_hex[chunk_idx * 8..(chunk_idx + 1) * 8], 16).ok()?;
            let le = word.to_le_bytes();
            bytes[chunk_idx * 4..chunk_idx * 4 + 4].copy_from_slice(&le);
        }
        return Some((Ipv6Addr::from(bytes).to_string(), port));
    }
    None
}

pub fn decode_linux_tcp_state(hex: &str) -> ConnectionState {
    match hex {
        "01" => ConnectionState::Established,
        "02" => ConnectionState::SynSent,
        "03" => ConnectionState::SynRecv,
        "04" | "05" => ConnectionState::FinWait,
        "06" => ConnectionState::TimeWait,
        "07" => ConnectionState::Closed,
        "08" => ConnectionState::CloseWait,
        "0A" | "0a" => ConnectionState::Listen,
        _ => ConnectionState::Unknown,
    }
}

fn build_linux_inode_process_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let comm_path = entry.path().join("comm");
        let proc_name = std::fs::read_to_string(comm_path)
            .map_or_else(|_| format!("pid-{pid}"), |s| s.trim().to_string());
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            map.insert(inode, (pid, proc_name.clone()));
        }
    }

    map
}

pub fn parse_linux_proc_net_table(
    raw: &str,
    protocol: Protocol,
    inode_map: &HashMap<u64, (u32, String)>,
    ts: u64,
) -> Vec<ConnectionRecord> {
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((src_ip, src_port)) = decode_proc_ipv4(cols[1]) else {
            continue;
        };
        let Some((dst_ip, dst_port)) = decode_proc_ipv4(cols[2]) else {
            continue;
        };
        let state = if protocol == Protocol::Tcp {
            decode_linux_tcp_state(cols[3])
        } else {
            ConnectionState::Established
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let (pid, process_name) = inode_map
            .get(&inode)
            .map_or_else(|| (None, "kernel/unattributed".into()), |(p, n)| (Some(*p), n.clone()));
        let inferred_service = infer_service_from_port(dst_port)
            .or_else(|| infer_service_from_port(src_port))
            .map(str::to_string);

        out.push(ConnectionRecord {
            timestamp_ms: ts,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol,
            state,
            pid,
            process_name,
            container_id: None,
            inferred_service,
            bytes_tx: 0,
            bytes_rx: 0,
            packets_tx: 0,
            packets_rx: 0,
            rtt_ms: None,
            retransmissions: 0,
            duration_secs: 0,
            observed_directly: true,
        });
    }
    out
}

fn collect_linux_connections(ts: u64) -> Vec<ConnectionRecord> {
    let inode_map = build_linux_inode_process_map();
    let mut all = Vec::new();
    for (path, proto) in [
        ("/proc/net/tcp", Protocol::Tcp),
        ("/proc/net/tcp6", Protocol::Tcp),
        ("/proc/net/udp", Protocol::Udp),
        ("/proc/net/udp6", Protocol::Udp),
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            all.extend(parse_linux_proc_net_table(&raw, proto, &inode_map, ts));
        }
    }
    all
}

pub fn parse_windows_netstat_e(raw: &str) -> (u64, u64) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.to_lowercase().starts_with("bytes") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                let rx = parts[1].parse::<u64>().unwrap_or(0);
                let tx = parts[2].parse::<u64>().unwrap_or(0);
                return (rx, tx);
            }
        }
    }
    (0, 0)
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (ip, port_str) = rest.split_once("]:")?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((ip.to_string(), port));
    }
    let (ip, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().unwrap_or(0);
    Some((ip.to_string(), port))
}

pub fn parse_windows_netstat_ano(
    raw: &str,
    pid_names: &HashMap<u32, String>,
    ts: u64,
) -> Vec<ConnectionRecord> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto = match cols[0].to_uppercase().as_str() {
            "TCP" => Protocol::Tcp,
            "UDP" => Protocol::Udp,
            _ => continue,
        };
        let Some((src_ip, src_port)) = split_host_port(cols[1]) else {
            continue;
        };
        let (dst_ip, dst_port) = split_host_port(cols[2]).unwrap_or_else(|| ("0.0.0.0".into(), 0));

        let (state, pid_str) = if proto == Protocol::Tcp && cols.len() >= 5 {
            let st = match cols[3].to_uppercase().as_str() {
                "ESTABLISHED" => ConnectionState::Established,
                "LISTENING" => ConnectionState::Listen,
                "SYN_SENT" => ConnectionState::SynSent,
                "SYN_RECEIVED" => ConnectionState::SynRecv,
                "FIN_WAIT_1" | "FIN_WAIT_2" => ConnectionState::FinWait,
                "TIME_WAIT" => ConnectionState::TimeWait,
                "CLOSE_WAIT" => ConnectionState::CloseWait,
                _ => ConnectionState::Unknown,
            };
            (st, cols[4])
        } else {
            (ConnectionState::Established, cols[3])
        };

        let pid = pid_str.parse::<u32>().ok();
        let process_name = pid
            .and_then(|p| pid_names.get(&p).cloned())
            .unwrap_or_else(|| pid.map_or_else(|| "system".into(), |p| format!("pid-{p}")));
        let inferred_service = infer_service_from_port(dst_port)
            .or_else(|| infer_service_from_port(src_port))
            .map(str::to_string);

        out.push(ConnectionRecord {
            timestamp_ms: ts,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol: proto,
            state,
            pid,
            process_name,
            container_id: None,
            inferred_service,
            bytes_tx: 0,
            bytes_rx: 0,
            packets_tx: 0,
            packets_rx: 0,
            rtt_ms: None,
            retransmissions: 0,
            duration_secs: 0,
            observed_directly: true,
        });
    }
    out
}

fn collect_windows_connections(ts: u64) -> Vec<ConnectionRecord> {
    let mut pid_names = HashMap::new();
    if let Ok(tl) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
        let text = String::from_utf8_lossy(&tl.stdout);
        for line in text.lines() {
            let fields: Vec<&str> = line.split("\",\"").collect();
            if fields.len() >= 2 {
                let name = fields[0].trim_matches('"').to_string();
                if let Ok(pid) = fields[1].trim_matches('"').parse::<u32>() {
                    pid_names.insert(pid, name);
                }
            }
        }
    }

    let Ok(out) = Command::new("netstat").arg("-ano").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_netstat_ano(&text, &pid_names, ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_proc_ipv4_loopback() {
        let (ip, port) = decode_proc_ipv4("0100007F:1F90").unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 8080);
    }

    #[test]
    fn test_parse_windows_netstat_lines() {
        let sample = "  TCP    127.0.0.1:51234    127.0.0.1:5432    ESTABLISHED    4242\n";
        let mut names = HashMap::new();
        names.insert(4242, "node.exe".into());
        let rows = parse_windows_netstat_ano(sample, &names, 1000);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].process_name, "node.exe");
        assert_eq!(rows[0].inferred_service.as_deref(), Some("postgres"));
    }
}
