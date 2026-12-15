//! Formats a socket snapshot as JSON for `--json`.
//!
//! Written by hand rather than with `serde`: the format is small and fixed, and this keeps
//! `sockettop` at two dependencies. The output is one JSON object with a `sockets` array, one socket
//! per line, so it reads well in a terminal and pipes straight into tools such as `jq`:
//!
//! ```text
//! {"version": 1, "hidden_owners": 0, "sockets": [
//!   {"proto": "tcp", "state": "LISTEN", "local": {"address": "127.0.0.1", "port": 631, "service": "ipp"}, ...},
//!   ...
//! ]}
//! ```

use std::collections::HashMap;
use std::fmt::Write;
use std::net::SocketAddr;

use crate::net_sockets::{SocketEntry, display_ip, display_state_for_proto};
use crate::proc_map::{InodeMap, ProcessInfo, count_hidden_owners};
use crate::services::ServiceNames;

/// Appends `value` to `out` as a quoted JSON string, escaping as RFC 8259 requires.
///
/// Process names and command lines can contain any character, including quotes, backslashes, and
/// control characters, so everything that is not plain text is escaped.
fn push_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Remaining control characters (U+0000 to U+001F) must be written as `\u00XX`.
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends `value` as a JSON string, or `null` when it is `None`.
fn push_optional_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => push_string(out, v),
        None => out.push_str("null"),
    }
}

/// Appends an endpoint as `{"address": "...", "port": N, "service": "..." | null}`. The address
/// is shown as in the table (see [`display_ip`]), so `jq` filters on an IPv4 address match both
/// kinds of socket. `service` is the port's name from `/etc/services`, such as `https`, and
/// `host` the address's host name, looked up only with `--resolve`.
fn push_endpoint(
    out: &mut String,
    proto: &str,
    addr: SocketAddr,
    names: Option<&ServiceNames>,
    host: Option<&str>,
) {
    out.push_str("{\"address\": ");
    push_string(out, &display_ip(addr).to_string());
    let _ = write!(out, ", \"port\": {}, \"service\": ", addr.port());
    push_optional_string(out, names.and_then(|n| n.name(proto, addr.port())));
    out.push_str(", \"host\": ");
    push_optional_string(out, host);
    out.push('}');
}

/// Appends one owning process as `{"pid": N, "name": "...", "cmdline": "..." | null}`.
fn push_owner(out: &mut String, owner: &ProcessInfo) {
    let _ = write!(out, "{{\"pid\": {}, \"name\": ", owner.pid);
    push_string(out, &owner.name);
    out.push_str(", \"cmdline\": ");
    push_optional_string(out, owner.cmdline.as_deref());
    out.push('}');
}

/// Appends one socket as a single-line JSON object.
fn push_socket(
    out: &mut String,
    sock: &SocketEntry,
    proc_map: &InodeMap,
    user_names: &HashMap<u32, String>,
    names: Option<&ServiceNames>,
) {
    out.push_str("{\"proto\": ");
    push_string(out, sock.proto);
    // Unix sockets have a type and path instead of IP endpoints and queue sizes.
    if let Some(unix) = &sock.unix {
        out.push_str(", \"type\": ");
        push_string(out, unix.kind.as_str());
        out.push_str(", \"path\": ");
        push_optional_string(out, unix.path.as_deref());
        // Inode of the socket at the other end, matching that entry's `inode`.
        match unix.peer {
            Some(peer) => {
                let _ = write!(out, ", \"peer\": {peer}");
            }
            None => out.push_str(", \"peer\": null"),
        }
    }
    out.push_str(", \"state\": ");
    push_string(out, display_state_for_proto(sock.proto, sock.state));
    if sock.unix.is_some() {
        out.push_str(", \"local\": null, \"remote\": null");
    } else {
        out.push_str(", \"local\": ");
        push_endpoint(out, sock.proto, sock.local_addr, names, None);
        out.push_str(", \"remote\": ");
        push_endpoint(
            out,
            sock.proto,
            sock.remote_addr,
            names,
            sock.remote_host.as_deref(),
        );
    }
    out.push_str(", \"uid\": ");
    match sock.uid {
        Some(uid) => {
            let _ = write!(out, "{uid}");
        }
        None => out.push_str("null"),
    }
    out.push_str(", \"user\": ");
    push_optional_string(
        out,
        sock.uid
            .and_then(|uid| user_names.get(&uid))
            .map(String::as_str),
    );
    let _ = write!(out, ", \"inode\": {}", sock.inode);
    if sock.unix.is_some() {
        out.push_str(", \"tx_queue\": null, \"rx_queue\": null");
    } else {
        let _ = write!(
            out,
            ", \"tx_queue\": {}, \"rx_queue\": {}",
            sock.tx_queue, sock.rx_queue
        );
    }
    // TCP counters from the kernel; a single snapshot has no speeds.
    match sock.traffic {
        Some(traffic) => {
            let stats = traffic.stats;
            let _ = write!(
                out,
                ", \"traffic\": {{\"bytes_sent\": {}, \"bytes_received\": {}, \"rtt_ms\": {:.3}, \"retransmits\": {}}}",
                stats.bytes_sent,
                stats.bytes_received,
                f64::from(stats.rtt_us) / 1000.0,
                stats.retransmits
            );
        }
        None => out.push_str(", \"traffic\": null"),
    }
    out.push_str(", \"owners\": [");
    // Lowest PID first, matching the table; empty when the owner is hidden or kernel-held.
    let owners = proc_map
        .get(&sock.inode)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (i, owner) in owners.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_owner(out, owner);
    }
    out.push_str("]}");
}

/// Version of the JSON format. It goes up only when a change could break a script that reads
/// it (a field renamed, removed, or given another meaning); new fields don't change it.
pub const JSON_FORMAT_VERSION: u32 = 1;

/// Formats `sockets` as a JSON document:
/// `{"version": 1, "hidden_owners": N, "sockets": [...]}`, one socket per line. `hidden_owners` counts the listed sockets whose owner exists but could not be read
/// (other users' processes without root); their `owners` arrays are empty.
pub fn format_sockets_json(
    sockets: &[SocketEntry],
    proc_map: &InodeMap,
    user_names: &HashMap<u32, String>,
    names: Option<&ServiceNames>,
) -> String {
    let hidden = count_hidden_owners(proc_map, sockets.iter().map(|sock| sock.inode));
    let mut out = format!(
        "{{\"version\": {JSON_FORMAT_VERSION}, \"hidden_owners\": {hidden}, \"sockets\": ["
    );
    for (i, sock) in sockets.iter().enumerate() {
        out.push_str(if i == 0 { "\n  " } else { ",\n  " });
        push_socket(&mut out, sock, proc_map, user_names, names);
    }
    if !sockets.is_empty() {
        out.push('\n');
    }
    out.push_str("]}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_sockets::TcpState;

    fn quoted(value: &str) -> String {
        let mut out = String::new();
        push_string(&mut out, value);
        out
    }

    fn socket(proto: &'static str, local: &str, remote: &str, state: TcpState) -> SocketEntry {
        SocketEntry {
            proto,
            local_addr: local.parse().unwrap(),
            remote_addr: remote.parse().unwrap(),
            state,
            uid: Some(1000),
            inode: 42,
            tx_queue: 16,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        }
    }

    #[test]
    fn escapes_strings_as_json_requires() {
        assert_eq!(quoted("nginx"), r#""nginx""#);
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r"C:\path"), r#""C:\\path""#);
        assert_eq!(quoted("a\nb\tc\rd"), r#""a\nb\tc\rd""#);
        // Other control characters use `\u00XX`; DEL (U+007F) is allowed as is.
        assert_eq!(quoted("\u{0}\u{1b}\u{7f}"), "\"\\u0000\\u001b\u{7f}\"");
        // Non-ASCII text passes through unchanged (JSON is UTF-8).
        assert_eq!(quoted("café ▸"), "\"café ▸\"");
    }

    #[test]
    fn formats_socket_with_owners_user_and_unwrapped_ipv4() {
        let sock = socket(
            "tcp6",
            "[::ffff:192.168.1.42]:8443",
            "[2001:db8::10]:51514",
            TcpState::Established,
        );
        let mut proc_map = HashMap::new();
        proc_map.insert(
            42,
            vec![
                ProcessInfo {
                    pid: 100,
                    name: "nginx".to_string(),
                    cmdline: Some("nginx: master process".to_string()),
                },
                ProcessInfo {
                    pid: 101,
                    name: "nginx".to_string(),
                    cmdline: None,
                },
            ],
        );
        let users = HashMap::from([(1000, "alice".to_string())]);

        let json = format_sockets_json(&[sock], &proc_map, &users, None);
        assert_eq!(
            json,
            concat!(
                "{\"version\": 1, \"hidden_owners\": 0, \"sockets\": [\n",
                "  {\"proto\": \"tcp6\", \"state\": \"ESTABLISHED\", ",
                "\"local\": {\"address\": \"192.168.1.42\", \"port\": 8443, \"service\": null, \"host\": null}, ",
                "\"remote\": {\"address\": \"2001:db8::10\", \"port\": 51514, \"service\": null, \"host\": null}, ",
                "\"uid\": 1000, \"user\": \"alice\", \"inode\": 42, \"tx_queue\": 16, \"rx_queue\": 0, \"traffic\": null, ",
                "\"owners\": [{\"pid\": 100, \"name\": \"nginx\", \"cmdline\": \"nginx: master process\"}, ",
                "{\"pid\": 101, \"name\": \"nginx\", \"cmdline\": null}]}\n",
                "]}\n",
            )
        );
    }

    #[test]
    fn unmapped_socket_has_null_user_and_no_owners() {
        let sock = socket("udp", "0.0.0.0:5353", "0.0.0.0:0", TcpState::Close);
        let json = format_sockets_json(&[sock], &HashMap::new(), &HashMap::new(), None);
        assert!(json.contains("\"state\": \"UNCONN\""));
        assert!(json.contains("\"user\": null"));
        assert!(json.contains("\"owners\": []"));
        // Inode 42 has no readable owner, so it counts as hidden.
        assert!(json.starts_with("{\"version\": 1, \"hidden_owners\": 1, "));
    }

    #[test]
    fn empty_snapshot_is_valid_json() {
        assert_eq!(
            format_sockets_json(&[], &HashMap::new(), &HashMap::new(), None),
            "{\"version\": 1, \"hidden_owners\": 0, \"sockets\": []}\n"
        );
    }

    #[test]
    fn separates_several_sockets_with_commas() {
        let a = socket("tcp", "127.0.0.1:631", "0.0.0.0:0", TcpState::Listen);
        let b = socket("tcp", "127.0.0.1:8080", "0.0.0.0:0", TcpState::Listen);
        let json = format_sockets_json(&[a, b], &HashMap::new(), &HashMap::new(), None);
        let lines: Vec<&str> = json.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[1].ends_with("},"));
        assert!(lines[2].ends_with('}'));
        assert_eq!(lines[3], "]}");
    }

    #[test]
    fn unix_sockets_have_a_type_and_path_instead_of_endpoints() {
        let entries = [crate::net_sockets::parse_unix_line(
            "0000000000000000: 00000002 00000000 00010000 0001 01 20112 /run/user/1000/bus",
        )
        .unwrap()];
        let json = format_sockets_json(&entries, &HashMap::new(), &HashMap::new(), None);
        assert!(
            json.contains(
                r#"{"proto": "unix", "type": "stream", "path": "/run/user/1000/bus", "peer": null, "state": "LISTEN", "local": null, "remote": null, "uid": null, "user": null, "inode": 20112, "tx_queue": null, "rx_queue": null, "traffic": null, "owners": []}"#
            ),
            "{json}"
        );
    }

    #[test]
    fn endpoints_carry_their_service_name() {
        let names = ServiceNames::parse("https 443/tcp\n", "", "32768 60999\n");
        let sock = socket(
            "tcp",
            "192.168.2.102:44276",
            "140.82.112.25:443",
            TcpState::Established,
        );
        let json = format_sockets_json(&[sock], &HashMap::new(), &HashMap::new(), Some(&names));
        assert!(
            json.contains(
                r#""local": {"address": "192.168.2.102", "port": 44276, "service": null, "host": null}"#
            ),
            "{json}"
        );
        assert!(
            json.contains(
                r#""remote": {"address": "140.82.112.25", "port": 443, "service": "https", "host": null}"#
            ),
            "{json}"
        );
    }

    #[test]
    fn tcp_traffic_and_unix_peers_are_included() {
        use crate::diag::{TcpStats, Traffic};
        let mut tcp = socket(
            "tcp",
            "192.168.2.102:44276",
            "140.82.112.25:443",
            TcpState::Established,
        );
        tcp.traffic = Some(Traffic {
            stats: TcpStats {
                bytes_sent: 1_000,
                bytes_received: 5_000_000,
                rtt_us: 12_500,
                retransmits: 3,
            },
            rate: None,
        });
        let json = format_sockets_json(&[tcp], &HashMap::new(), &HashMap::new(), None);
        assert!(
            json.contains(r#""traffic": {"bytes_sent": 1000, "bytes_received": 5000000, "rtt_ms": 12.500, "retransmits": 3}"#),
            "{json}"
        );
    }
}
