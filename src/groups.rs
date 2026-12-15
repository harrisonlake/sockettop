//! Groups sockets by the process that owns them, for the `P` view and `--group`.
//!
//! Each socket counts toward its primary owner, the lowest PID holding it, the same process the
//! socket table shows. Sockets whose owner is hidden or that are kernel-held form one group with
//! no PID, listed last.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use crate::diag::Rate;
use crate::net_sockets::{SocketEntry, SocketKey, TcpState, display_ip, socket_key};
use crate::proc_map::{InodeMap, primary_owner};

/// Identifies a group across refreshes: the owner's PID, or `None` for sockets with no owner.
pub type GroupKey = Option<u32>;

/// One process and a summary of its sockets.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessGroup {
    /// Owning PID; `None` for the group of sockets whose owner is hidden or that are kernel-held.
    pub pid: GroupKey,
    /// Process name, or `-` for the no-owner group.
    pub name: String,
    /// Full command line, when readable.
    pub cmdline: Option<String>,
    /// UID of the process's sockets (the first one seen), for the inspector's user line.
    pub uid: Option<u32>,
    /// Number of sockets.
    pub sockets: usize,
    /// Number of TCP and TCP6 sockets.
    pub tcp: usize,
    /// Number of UDP and UDP6 sockets.
    pub udp: usize,
    /// Number of raw sockets.
    pub raw: usize,
    /// Number of Unix domain sockets.
    pub unix: usize,
    /// Number of TCP and Unix sockets in `LISTEN`.
    pub listen: usize,
    /// Number of sockets in `ESTABLISHED` (`CONNECTED` for Unix sockets).
    pub established: usize,
    /// Local addresses the process accepts on: TCP `LISTEN` and unconnected UDP sockets.
    pub listening: Vec<SocketAddr>,
    /// Paths of the process's listening Unix sockets.
    pub listening_paths: Vec<String>,
    /// Remote hosts with at least one connection, most connections first.
    pub remote_hosts: Vec<(IpAddr, usize)>,
    /// Every socket in the group, to mark the group when one of them is new.
    pub socket_keys: Vec<SocketKey>,
    /// Combined speed of the group's TCP connections; `None` until a speed is known.
    pub rate: Option<Rate>,
}

impl ProcessGroup {
    /// Starts an empty group for `pid`.
    fn new(pid: GroupKey, name: String, cmdline: Option<String>) -> Self {
        Self {
            pid,
            name,
            cmdline,
            uid: None,
            sockets: 0,
            tcp: 0,
            udp: 0,
            raw: 0,
            unix: 0,
            listen: 0,
            established: 0,
            listening: Vec::new(),
            listening_paths: Vec::new(),
            remote_hosts: Vec::new(),
            socket_keys: Vec::new(),
            rate: None,
        }
    }

    /// The key that finds this group again after a refresh.
    pub fn key(&self) -> GroupKey {
        self.pid
    }
}

/// Returns `true` for a UDP socket that is bound but not connected (shown as `UNCONN`).
fn is_unconnected_udp(sock: &SocketEntry) -> bool {
    sock.proto.starts_with("udp") && sock.state == TcpState::Close
}

/// Groups `sockets` by owning process, most sockets first; the no-owner group always comes last.
pub fn group_by_process(sockets: &[SocketEntry], proc_map: &InodeMap) -> Vec<ProcessGroup> {
    let mut groups: Vec<ProcessGroup> = Vec::new();
    let mut index: HashMap<GroupKey, usize> = HashMap::new();
    // Remote host counts per group, turned into each group's sorted list at the end.
    let mut hosts: Vec<HashMap<IpAddr, usize>> = Vec::new();

    for sock in sockets {
        let owner = primary_owner(proc_map, sock.inode);
        let key = owner.map(|p| p.pid);
        let slot = *index.entry(key).or_insert_with(|| {
            groups.push(match owner {
                Some(p) => ProcessGroup::new(key, p.name.clone(), p.cmdline.clone()),
                None => ProcessGroup::new(None, "-".to_string(), None),
            });
            hosts.push(HashMap::new());
            groups.len() - 1
        });
        let group = &mut groups[slot];

        if let Some(uid) = sock.uid {
            group.uid.get_or_insert(uid);
        }
        group.sockets += 1;
        group.socket_keys.push(socket_key(sock));
        if let Some(rate) = sock.traffic.and_then(|t| t.rate) {
            let total = group.rate.get_or_insert_default();
            total.down += rate.down;
            total.up += rate.up;
        }
        if let Some(unix) = &sock.unix {
            group.unix += 1;
            if sock.state == TcpState::Listen {
                group.listen += 1;
                if let Some(path) = &unix.path {
                    group.listening_paths.push(path.clone());
                }
            }
            if sock.state == TcpState::Established {
                group.established += 1;
            }
            // No IP endpoints: nothing more to count.
            continue;
        }
        if sock.proto.starts_with("tcp") {
            group.tcp += 1;
        } else if sock.proto.starts_with("raw") {
            // Raw sockets have an IP protocol rather than a port: nothing more to count.
            group.raw += 1;
            continue;
        } else {
            group.udp += 1;
        }
        if sock.state == TcpState::Listen && sock.proto.starts_with("tcp") {
            group.listen += 1;
        }
        if sock.state == TcpState::Established {
            group.established += 1;
        }
        if (sock.state == TcpState::Listen && sock.proto.starts_with("tcp"))
            || is_unconnected_udp(sock)
        {
            group.listening.push(sock.local_addr);
        }
        // A remote address of 0.0.0.0 or :: means "not connected", not a host.
        let remote = display_ip(sock.remote_addr);
        if !remote.is_unspecified() {
            *hosts[slot].entry(remote).or_default() += 1;
        }
    }

    for (group, counts) in groups.iter_mut().zip(hosts) {
        let mut list: Vec<(IpAddr, usize)> = counts.into_iter().collect();
        // Most connections first; ties by address so the order is stable between refreshes.
        list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        group.remote_hosts = list;
        group.listening.sort();
        group.listening.dedup();
        group.listening_paths.sort();
        group.listening_paths.dedup();
    }

    groups.sort_by(|a, b| {
        a.pid
            .is_none()
            .cmp(&b.pid.is_none())
            .then(b.sockets.cmp(&a.sockets))
            .then(a.name.cmp(&b.name))
            .then(a.pid.cmp(&b.pid))
    });
    groups
}

/// Formats groups as the plain-text table printed by `--once --group`.
pub fn format_group_table(groups: &[ProcessGroup]) -> String {
    let mut out = format!(
        "{:<8} {:>7} {:>5} {:>5} {:>6} {:>5} {:>5}  {}\n",
        "PID", "SOCKETS", "TCP", "UDP", "LISTEN", "ESTAB", "HOSTS", "PROCESS"
    );
    out.push_str(&format!("{}\n", "-".repeat(60)));
    for g in groups {
        let pid = g.pid.map_or("-".to_string(), |p| p.to_string());
        let name = if g.pid.is_some() {
            g.name.as_str()
        } else {
            "(no owner)"
        };
        out.push_str(&format!(
            "{:<8} {:>7} {:>5} {:>5} {:>6} {:>5} {:>5}  {}\n",
            pid,
            g.sockets,
            g.tcp,
            g.udp,
            g.listen,
            g.established,
            g.remote_hosts.len(),
            name
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_map::ProcessInfo;

    fn sock(
        proto: &'static str,
        local: &str,
        remote: &str,
        state: TcpState,
        inode: u64,
    ) -> SocketEntry {
        SocketEntry {
            proto,
            local_addr: local.parse().unwrap(),
            remote_addr: remote.parse().unwrap(),
            state,
            uid: Some(1000),
            inode,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
        }
    }

    fn owner(pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
            cmdline: Some(format!("/usr/bin/{name}")),
        }
    }

    fn sample() -> (Vec<SocketEntry>, InodeMap) {
        let sockets = vec![
            // firefox (PID 300): three connections, two to the same host.
            sock(
                "tcp",
                "10.0.0.2:5000",
                "140.82.113.26:443",
                TcpState::Established,
                1,
            ),
            sock(
                "tcp",
                "10.0.0.2:5001",
                "140.82.113.26:443",
                TcpState::Established,
                2,
            ),
            sock(
                "tcp6",
                "[::ffff:10.0.0.2]:5002",
                "[::ffff:35.186.224.39]:443",
                TcpState::Established,
                3,
            ),
            // cupsd (PID 100): a TCP listener and an unconnected UDP socket.
            sock("tcp", "127.0.0.1:631", "0.0.0.0:0", TcpState::Listen, 4),
            sock("udp", "0.0.0.0:631", "0.0.0.0:0", TcpState::Close, 5),
            // Shared by PIDs 200 and 201: counts toward 200 only.
            sock("tcp", "0.0.0.0:80", "0.0.0.0:0", TcpState::Listen, 6),
            // No owner: a hidden socket and a kernel-held TIME-WAIT.
            sock(
                "tcp",
                "10.0.0.2:5003",
                "1.1.1.1:443",
                TcpState::Established,
                7,
            ),
            sock("tcp", "10.0.0.2:5004", "1.1.1.1:443", TcpState::TimeWait, 0),
        ];
        let mut map: InodeMap = HashMap::new();
        for inode in 1..=3 {
            map.insert(inode, vec![owner(300, "firefox")]);
        }
        map.insert(4, vec![owner(100, "cupsd")]);
        map.insert(5, vec![owner(100, "cupsd")]);
        map.insert(6, vec![owner(200, "nginx"), owner(201, "nginx")]);
        (sockets, map)
    }

    #[test]
    fn groups_by_primary_owner_with_no_owner_last() {
        let (sockets, map) = sample();
        let groups = group_by_process(&sockets, &map);
        let order: Vec<(GroupKey, usize)> = groups.iter().map(|g| (g.pid, g.sockets)).collect();
        // Most sockets first, then by name; the no-owner group is last despite having 2.
        assert_eq!(
            order,
            [(Some(300), 3), (Some(100), 2), (Some(200), 1), (None, 2)]
        );
        assert_eq!(groups[3].name, "-");
        assert_eq!(
            groups.iter().map(|g| g.sockets).sum::<usize>(),
            sockets.len()
        );
    }

    #[test]
    fn counts_protocols_states_listeners_and_hosts() {
        let (sockets, map) = sample();
        let groups = group_by_process(&sockets, &map);

        let firefox = &groups[0];
        assert_eq!((firefox.tcp, firefox.udp), (3, 0));
        assert_eq!((firefox.listen, firefox.established), (0, 3));
        assert!(firefox.listening.is_empty());
        // IPv4-mapped addresses count as the same host as plain IPv4; busiest host first.
        assert_eq!(
            firefox.remote_hosts,
            [
                ("140.82.113.26".parse().unwrap(), 2),
                ("35.186.224.39".parse().unwrap(), 1)
            ]
        );
        assert_eq!(firefox.cmdline.as_deref(), Some("/usr/bin/firefox"));
        assert_eq!(firefox.uid, Some(1000));

        let cupsd = &groups[1];
        assert_eq!((cupsd.tcp, cupsd.udp, cupsd.listen), (1, 1, 1));
        assert_eq!(
            cupsd.listening,
            [
                "0.0.0.0:631".parse().unwrap(),
                "127.0.0.1:631".parse().unwrap()
            ]
        );
        // Unconnected sockets have no remote host.
        assert!(cupsd.remote_hosts.is_empty());
    }

    #[test]
    fn empty_input_has_no_groups() {
        assert!(group_by_process(&[], &HashMap::new()).is_empty());
    }

    #[test]
    fn formats_the_plain_text_table() {
        let (sockets, map) = sample();
        let table = format_group_table(&group_by_process(&sockets, &map));
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 2 + 4);
        assert!(lines[0].starts_with("PID"));
        assert!(lines[0].ends_with("PROCESS"));
        assert_eq!(
            lines[2],
            "300            3     3     0      0     3     2  firefox"
        );
        assert_eq!(
            lines[5],
            "-              2     2     0      0     1     1  (no owner)"
        );
    }
}
