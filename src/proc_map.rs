//! Maps Linux socket inodes from `/proc/<pid>/fd` back to the processes that hold them.
//!
//! Kernel socket tables such as `/proc/net/tcp` list numeric socket inodes rather than PIDs.
//! This module scans `/proc` to connect those inodes to running processes so `sockettop` can show
//! which programs own each connection. One socket can have several owners: forking servers such
//! as `nginx` or `sshd` share their listening socket with every worker.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

/// Process details resolved for a socket inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Linux process ID (`PID`) that holds an open file descriptor to the socket.
    pub pid: u32,
    /// Short command name read from `/proc/<pid>/comm`.
    pub name: String,
    /// Full command line from `/proc/<pid>/cmdline`, arguments joined by spaces.
    ///
    /// `None` for kernel threads and zombies, whose `cmdline` is empty, or when it is unreadable.
    pub cmdline: Option<String>,
}

/// Socket inode to every process holding it, sorted by PID so the lowest (usually the parent
/// that opened the socket before forking) comes first.
pub type InodeMap = HashMap<u64, Vec<ProcessInfo>>;

/// The user a process runs as: the owner of its `/proc/<pid>` directory. `None` if it exited.
pub fn process_uid(pid: u32) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(format!("/proc/{pid}"))
        .ok()
        .map(|m| m.uid())
}

/// Returns the owner shown in the table's `PID` column: the lowest PID holding `inode`.
pub fn primary_owner(map: &InodeMap, inode: u64) -> Option<&ProcessInfo> {
    map.get(&inode).and_then(|owners| owners.first())
}

/// Formats the `PROCESS` column: the primary owner's name, plus `(+N)` when `N` other processes
/// share the socket. Returns `None` for unmapped sockets.
pub fn owner_label(map: &InodeMap, inode: u64) -> Option<String> {
    let owners = map.get(&inode)?;
    let first = owners.first()?;
    Some(match owners.len() {
        1 => first.name.clone(),
        n => format!("{} (+{})", first.name, n - 1),
    })
}

/// Returns `true` when the socket's owner exists but could not be read: the socket has an inode
/// (so some process holds it) yet no process was found for it. That happens for other users'
/// processes when `sockettop` runs without root.
///
/// Kernel-held sockets such as `TIME-WAIT` report inode `0` and have no owner at all, so they are
/// not counted: running with `sudo` would not reveal one.
pub fn is_owner_hidden(map: &InodeMap, inode: u64) -> bool {
    inode != 0 && !map.contains_key(&inode)
}

/// Counts the inodes in `inodes` whose owner is hidden (see [`is_owner_hidden`]).
pub fn count_hidden_owners(map: &InodeMap, inodes: impl IntoIterator<Item = u64>) -> usize {
    inodes
        .into_iter()
        .filter(|&inode| is_owner_hidden(map, inode))
        .count()
}

/// Parses a symlink target like `"socket:[48291]"` and returns the inode number `48291`.
///
/// Returns `None` if the target is not a socket symlink (for example a pipe or regular file)
/// or if the value inside brackets is not a valid `u64`.
fn parse_socket_inode_link(target: &str) -> Option<u64> {
    // Extract the substring between `"socket:["` and the trailing `']'`.
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

/// Reads `/proc/<pid>/comm` and returns the trimmed process name.
///
/// Falls back to `"<unknown>"` when the file cannot be read or is empty.
fn read_process_name(pid_dir: &Path) -> String {
    // Read as bytes: a process can give itself a name that isn't UTF-8.
    match fs::read(pid_dir.join("comm")) {
        Ok(comm) => {
            let comm = String::from_utf8_lossy(&comm);
            // Strip the trailing newline the kernel adds.
            let trimmed = comm.trim_end_matches('\n');
            if trimmed.trim().is_empty() {
                "<unknown>".to_string()
            } else {
                crate::text::printable(trimmed).into_owned()
            }
        }
        // Unreadable or vanished `comm` files fall back rather than failing the scan.
        Err(_) => "<unknown>".to_string(),
    }
}

/// Turns the raw bytes of `/proc/<pid>/cmdline` into a readable command line.
///
/// Arguments are NUL-separated (with a trailing NUL); they are joined with single spaces.
/// Returns `None` when there are no arguments.
fn parse_cmdline(raw: &[u8]) -> Option<String> {
    let args: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| crate::text::printable(&String::from_utf8_lossy(arg)).into_owned())
        .collect();
    if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    }
}

/// Reads `/proc/<pid>/cmdline`, returning `None` if it is empty or unreadable.
fn read_cmdline(pid_dir: &Path) -> Option<String> {
    fs::read(pid_dir.join("cmdline"))
        .ok()
        .and_then(|raw| parse_cmdline(&raw))
}

/// Builds a lookup map from socket inode to its owning processes by walking `proc_root`.
///
/// Passing `proc_root` explicitly lets tests point this function at a temporary mock directory
/// instead of the live `/proc` filesystem. Entries for processes that exit mid-scan or belong
/// to restricted users are skipped rather than aborting the scan.
pub fn build_inode_map_from_proc(proc_root: &Path) -> io::Result<InodeMap> {
    let mut map: InodeMap = HashMap::new();

    for entry in fs::read_dir(proc_root)? {
        // Ignore transient directory entry errors while walking `/proc`.
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };

        // Skip non-PID entries under `/proc` (such as `net`, `sys`, or `self`).
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };

        let pid_path = entry.path();
        let fd_dir = pid_path.join("fd");

        // Skip processes whose `fd` directory is restricted or disappears mid-iteration.
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        // Read `comm` and `cmdline` lazily, only once this process turns out to own a socket.
        let mut info: Option<ProcessInfo> = None;

        for fd_entry in fds.flatten() {
            // Skip broken/vanished fd symlinks or non-UTF8 targets.
            let Ok(link_target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(link_str) = link_target.to_str() else {
                continue;
            };
            let Some(inode) = parse_socket_inode_link(link_str) else {
                continue;
            };

            let info = info
                .get_or_insert_with(|| ProcessInfo {
                    pid,
                    name: read_process_name(&pid_path),
                    cmdline: read_cmdline(&pid_path),
                })
                .clone();

            // One process can hold several descriptors to the same socket (after `dup`); list it once.
            let owners = map.entry(inode).or_default();
            if !owners.iter().any(|owner| owner.pid == pid) {
                owners.push(info);
            }
        }
    }

    // `/proc` is not listed in PID order, so sort owners to make the primary one deterministic.
    for owners in map.values_mut() {
        owners.sort_by_key(|owner| owner.pid);
    }

    Ok(map)
}

/// Scans the live `/proc` filesystem and returns a map of socket inodes to their owners.
pub fn build_inode_map() -> io::Result<InodeMap> {
    // Delegate to `build_inode_map_from_proc` so live scans and mock tests share one path.
    build_inode_map_from_proc(Path::new("/proc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_show_terminal_commands_as_text() {
        assert_eq!(
            parse_cmdline(b"sleep\0ev\x1b]0;owned\x07il\0").as_deref(),
            Some("sleep ev\\x1b]0;owned\\x07il")
        );
        assert_eq!(parse_cmdline(b"bad\xff\0").as_deref(), Some("bad\u{fffd}"));
    }
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Build an isolated temp directory per test to avoid collisions across parallel test runs.
    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sockettop_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("failed to create temp test directory");
        dir
    }

    // Create a mock `/proc/<pid>` with `comm`, `cmdline`, and the given fd symlink targets.
    fn mock_process(root: &Path, pid: u32, comm: &str, cmdline: &[u8], fds: &[&str]) {
        let pid_dir = root.join(pid.to_string());
        let fd_dir = pid_dir.join("fd");
        fs::create_dir_all(&fd_dir).expect("failed to create mock fd dir");
        fs::write(pid_dir.join("comm"), format!("{comm}\n")).expect("failed to write mock comm");
        fs::write(pid_dir.join("cmdline"), cmdline).expect("failed to write mock cmdline");
        for (fd, target) in fds.iter().enumerate() {
            symlink(target, fd_dir.join((fd + 3).to_string())).expect("failed to create symlink");
        }
    }

    #[test]
    fn parses_socket_symlink_format() {
        assert_eq!(parse_socket_inode_link("socket:[48291]"), Some(48291));
        assert_eq!(parse_socket_inode_link("pipe:[1234]"), None);
        assert_eq!(parse_socket_inode_link("socket:[notanumber]"), None);
        assert_eq!(parse_socket_inode_link("socket:[48291"), None);
    }

    #[test]
    fn counts_hidden_owners_but_not_kernel_held_sockets() {
        let mut map: InodeMap = HashMap::new();
        map.insert(
            10,
            vec![ProcessInfo {
                pid: 1,
                name: "init".to_string(),
                cmdline: None,
            }],
        );
        // 10 is mapped, 0 is kernel-held (TIME-WAIT), 20 and 30 have unreadable owners.
        assert!(!is_owner_hidden(&map, 10));
        assert!(!is_owner_hidden(&map, 0));
        assert!(is_owner_hidden(&map, 20));
        assert_eq!(count_hidden_owners(&map, [10, 0, 20, 30, 0]), 2);
    }

    #[test]
    fn parses_nul_separated_cmdline() {
        assert_eq!(
            parse_cmdline(b"/usr/bin/python3\0-m\0http.server\0"),
            Some("/usr/bin/python3 -m http.server".to_string())
        );
        // Kernel threads and zombies have an empty `cmdline`.
        assert_eq!(parse_cmdline(b""), None);
    }

    #[test]
    fn maps_socket_inodes_to_pid_comm_and_cmdline() {
        let root = unique_temp_dir("proc_map");
        // One socket symlink and one non-socket pipe symlink to verify filtering.
        mock_process(
            &root,
            4242,
            "sshd",
            b"sshd: /usr/bin/sshd -D\0",
            &["socket:[99101]", "pipe:[777]"],
        );

        // Add a non-numeric directory to verify non-PID `/proc` entries are ignored.
        fs::create_dir_all(root.join("net")).expect("failed to create non-numeric dir");

        let map = build_inode_map_from_proc(&root).expect("failed to build inode map");

        assert_eq!(
            map.get(&99101),
            Some(&vec![ProcessInfo {
                pid: 4242,
                name: "sshd".to_string(),
                cmdline: Some("sshd: /usr/bin/sshd -D".to_string()),
            }])
        );
        assert_eq!(map.get(&777), None);
        assert_eq!(map.len(), 1);

        // Best-effort cleanup of temporary test fixtures.
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lists_every_process_sharing_a_socket_once_lowest_pid_first() {
        let root = unique_temp_dir("proc_map_shared");
        // A forking server: workers inherit the parent's listening socket. Worker 300 also holds
        // a duplicate descriptor to it, which must not list the worker twice.
        mock_process(
            &root,
            300,
            "nginx",
            b"nginx: worker\0",
            &["socket:[5000]", "socket:[5000]"],
        );
        mock_process(&root, 100, "nginx", b"nginx: master\0", &["socket:[5000]"]);
        mock_process(&root, 200, "nginx", b"nginx: worker\0", &["socket:[5000]"]);

        let map = build_inode_map_from_proc(&root).expect("failed to build inode map");
        let pids: Vec<u32> = map[&5000].iter().map(|owner| owner.pid).collect();
        assert_eq!(pids, vec![100, 200, 300]);
        assert_eq!(primary_owner(&map, 5000).map(|owner| owner.pid), Some(100));
        assert_eq!(owner_label(&map, 5000).as_deref(), Some("nginx (+2)"));
        assert_eq!(owner_label(&map, 1), None);

        let _ = fs::remove_dir_all(&root);
    }
}
