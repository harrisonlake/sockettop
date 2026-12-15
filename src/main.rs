//! Entry point and terminal event loop for `sockettop`.
//!
//! Supports `--once` for plain stdout snapshots and an interactive `ratatui` +
//! `crossterm` terminal view with filtering, sorting, scrolling, inspector toggle,
//! and pause controls.

mod clipboard;
mod diag;
mod groups;
mod json;
mod net_sockets;
mod proc_map;
mod resolve;
mod services;
mod ui;
mod users;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::widgets::TableState;

use groups::{
    GroupKey, GroupSort, ProcessGroup, format_group_table, group_by_process, sort_groups,
};
use net_sockets::{
    SocketEntry, SocketKey, TcpState, address_column_width_named, display_ip,
    display_state_for_proto, format_socket_addr, parse_proc_net_raw, parse_proc_net_raw6,
    parse_proc_net_tcp, parse_proc_net_tcp6, parse_proc_net_udp, parse_proc_net_udp6,
    parse_proc_net_unix, socket_key,
};
use proc_map::{InodeMap, build_inode_map, count_hidden_owners, owner_label, primary_owner};
use ui::{TableLayout, UiSnapshot, clicked_row, draw_ui};

/// Command-line configuration controlling output mode and refresh cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CliConfig {
    /// Prints a single plain-text table to stdout and exits when `true`.
    once: bool,
    /// Prints a single JSON snapshot to stdout and exits when `true`; takes precedence over `once`.
    json: bool,
    /// Target refresh interval in milliseconds in interactive mode.
    interval_ms: u64,
    /// Prints usage to stdout and exits successfully when `true` (`--help` / `-h`).
    help: bool,
    /// Prints the version to stdout and exits successfully when `true` (`--version` / `-V`).
    version: bool,
    /// Filters from `--proto`, `--state`, and `--search`: applied to `--once` and `--json`
    /// output, and the starting filters of the interactive view.
    view: ViewOptions,
}

impl Default for CliConfig {
    /// Defaults to interactive TUI mode refreshing once every 1000 ms.
    fn default() -> Self {
        Self {
            once: false,
            json: false,
            interval_ms: 1000,
            help: false,
            version: false,
            view: ViewOptions::default(),
        }
    }
}

/// Usage text printed by `--help` (stdout) and after invalid arguments (stderr).
const USAGE: &str = "\
usage: sockettop [--once | --json] [--group] [--numeric] [--resolve]
               [--proto <p>] [--state <s>] [--search <text>] [-d <seconds>]

  --once              print one plain-text snapshot to stdout and exit
  --json              print one snapshot as JSON to stdout and exit
  --group             one row per process with its socket counts (with --once, or the starting
                      view; P switches views in the interactive view)
  -n, --numeric       show port numbers instead of service names (443, not https)
  -r, --resolve       show host names for remote addresses (sends them to your DNS server)
  --proto <p>         show only all (TCP, UDP, raw), tcp, udp, raw, or unix sockets
  --state <s>         show only all, established, listen, close-wait, time-wait, or unconn sockets
                      (connected is the same as established, for unix sockets)
  --search <text>     show only sockets matching text: process, PID, address, port, service name,
                      protocol, or state; for unix sockets, path and type
  -d, --delay <s>     refresh every <s> seconds in the interactive view, such as 0.5 (default 1)
  --interval-ms <ms>  the same in milliseconds, such as 500
  -V, --version       show the version
  -h, --help          show this help

In the interactive view the filters are where it starts; change them with f, p, and /.
Press ? there for every key.";

/// Filter mode applied to socket entries before rendering the TUI table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketFilter {
    /// Shows all parsed sockets regardless of state.
    All,
    /// Shows only active `ESTABLISHED` connections.
    Established,
    /// Shows only `LISTEN` TCP sockets waiting for inbound connections.
    Listen,
    /// Shows only TCP sockets in `CLOSE-WAIT` where the remote side closed first.
    CloseWait,
    /// Shows only TCP sockets in `TIME-WAIT` waiting out `2 * MSL` after local close.
    TimeWait,
    /// Shows only unconnected (`UNCONN`, kernel `07` / `Close`) UDP sockets.
    Unconn,
}

impl SocketFilter {
    /// Parses a `--state` value, ignoring case: the header labels such as `listen` or `time-wait`,
    /// and `connected`, the Unix name for `established`.
    fn from_cli(value: &str) -> Option<Self> {
        let value = value.to_ascii_uppercase();
        if value == "CONNECTED" {
            return Some(Self::Established);
        }
        [
            Self::All,
            Self::Established,
            Self::Listen,
            Self::CloseWait,
            Self::TimeWait,
            Self::Unconn,
        ]
        .into_iter()
        .find(|filter| filter.label() == value)
    }

    /// Returns `true` if this state can match sockets of `proto`, mirroring the `f` key's cycle:
    /// UDP sockets are never `LISTEN`, `CLOSE-WAIT`, or `TIME-WAIT`, TCP sockets never `UNCONN`,
    /// and Unix sockets never `CLOSE-WAIT` or `TIME-WAIT`.
    fn applies_to(self, proto: ProtoFilter) -> bool {
        match proto {
            ProtoFilter::All => true,
            ProtoFilter::Tcp => self != Self::Unconn,
            ProtoFilter::Udp | ProtoFilter::Raw => {
                matches!(self, Self::All | Self::Established | Self::Unconn)
            }
            ProtoFilter::Unix => !matches!(self, Self::CloseWait | Self::TimeWait),
        }
    }

    /// Cycles through state filters appropriate for the active protocol mode.
    fn next_for_proto(self, proto: ProtoFilter) -> Self {
        match proto {
            ProtoFilter::Unix => match self {
                Self::All => Self::Established,
                Self::Established => Self::Listen,
                Self::Listen => Self::Unconn,
                _ => Self::All,
            },
            ProtoFilter::Udp | ProtoFilter::Raw => match self {
                Self::All => Self::Unconn,
                Self::Unconn => Self::All,
                // If arriving from a TCP-only state filter, jump straight to `Unconn`.
                _ => Self::Unconn,
            },
            ProtoFilter::All | ProtoFilter::Tcp => match self {
                Self::All => Self::Established,
                Self::Established => Self::Listen,
                Self::Listen => Self::CloseWait,
                Self::CloseWait => Self::TimeWait,
                Self::TimeWait => Self::All,
                Self::Unconn => Self::All,
            },
        }
    }

    /// Normalizes `self` when switching protocols so stale TCP-only states do not linger in UDP mode.
    fn sanitize_for_proto(self, proto: ProtoFilter) -> Self {
        match proto {
            ProtoFilter::Udp | ProtoFilter::Raw => match self {
                Self::All | Self::Unconn | Self::Established => self,
                // Drop TCP-only states (such as `LISTEN` or `TIME-WAIT`) when restricting to UDP.
                _ => Self::All,
            },
            ProtoFilter::Unix => match self {
                Self::CloseWait | Self::TimeWait => Self::All,
                _ => self,
            },
            ProtoFilter::All | ProtoFilter::Tcp => self,
        }
    }

    /// Header label under `proto`: Unix sockets call `ESTABLISHED` `CONNECTED`.
    fn label_for(self, proto: ProtoFilter) -> &'static str {
        if proto == ProtoFilter::Unix && self == Self::Established {
            "CONNECTED"
        } else {
            self.label()
        }
    }

    /// Short uppercase label shown in the header bar.
    fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Established => "ESTABLISHED",
            Self::Listen => "LISTEN",
            Self::CloseWait => "CLOSE-WAIT",
            Self::TimeWait => "TIME-WAIT",
            Self::Unconn => "UNCONN",
        }
    }

    /// Returns `true` when `entry` matches this filter mode.
    fn matches(self, entry: &SocketEntry) -> bool {
        match self {
            Self::All => true,
            Self::Established => entry.state == TcpState::Established,
            // Kernel `LISTEN` applies to TCP (and Unix) sockets; UDP and raw sockets are
            // connectionless.
            Self::Listen => !connectionless(entry.proto) && entry.state == TcpState::Listen,
            Self::CloseWait => !connectionless(entry.proto) && entry.state == TcpState::CloseWait,
            Self::TimeWait => !connectionless(entry.proto) && entry.state == TcpState::TimeWait,
            // UDP sockets report unconnected state using kernel code `07` (`TcpState::Close`);
            // unconnected Unix sockets are parsed into the same state.
            Self::Unconn => {
                (connectionless(entry.proto) || entry.proto == "unix")
                    && entry.state == TcpState::Close
            }
        }
    }
}

/// `true` for UDP and raw sockets, which never listen or go through TCP's closing states.
fn connectionless(proto: &str) -> bool {
    matches!(proto, "udp" | "udp6" | "raw" | "raw6")
}

/// Protocol filter applied across IPv4 and IPv6 socket tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtoFilter {
    /// Shows every TCP, UDP, and raw socket. Unix sockets are left out:
    /// a desktop has hundreds, which would bury the network connections.
    All,
    /// Shows only TCP sockets (`tcp` and `tcp6`).
    Tcp,
    /// Shows only UDP sockets (`udp` and `udp6`).
    Udp,
    /// Shows only raw sockets (`raw` and `raw6`), such as those `ping` and DHCP clients use.
    Raw,
    /// Shows only Unix domain sockets, with their own table columns.
    Unix,
}

impl ProtoFilter {
    /// Parses a `--proto` value, ignoring case: `all`, `tcp`, `udp`, `raw`, or `unix`.
    fn from_cli(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "raw" => Some(Self::Raw),
            "unix" => Some(Self::Unix),
            _ => None,
        }
    }

    /// Cycles through protocol filter modes when pressing `p`.
    fn next(self) -> Self {
        match self {
            Self::All => Self::Tcp,
            Self::Tcp => Self::Udp,
            Self::Udp => Self::Raw,
            Self::Raw => Self::Unix,
            Self::Unix => Self::All,
        }
    }

    /// Short uppercase label shown in the TUI header bar.
    fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Raw => "RAW",
            Self::Unix => "UNIX",
        }
    }

    /// Returns `true` when `entry.proto` matches this protocol filter.
    fn matches(self, entry: &SocketEntry) -> bool {
        match self {
            Self::All => entry.unix.is_none(),
            Self::Tcp => matches!(entry.proto, "tcp" | "tcp6"),
            Self::Udp => matches!(entry.proto, "udp" | "udp6"),
            Self::Raw => matches!(entry.proto, "raw" | "raw6"),
            Self::Unix => entry.unix.is_some(),
        }
    }
}

/// Column sorting mode applied to filtered socket rows in the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMode {
    /// Preserves the order returned by `/proc/net/*`.
    None,
    /// Sorts numerically by local port number.
    LocalPort,
    /// Sorts numerically by remote port number.
    RemotePort,
    /// Sorts by owning PID (unmapped sockets sort last).
    Pid,
    /// Sorts Unix sockets by path (unnamed sockets sort last).
    Path,
    /// Sorts busiest connections first: by current speed, then by bytes moved.
    Traffic,
}

impl SortMode {
    /// Cycles through sort modes when pressing `s`: by path instead of port for Unix sockets.
    fn next(self, unix: bool) -> Self {
        match (self, unix) {
            (Self::None, false) => Self::LocalPort,
            (Self::LocalPort, false) => Self::RemotePort,
            (Self::RemotePort, false) => Self::Pid,
            (Self::Pid, false) => Self::Traffic,
            (Self::None, true) => Self::Path,
            (Self::Path, true) => Self::Pid,
            _ => Self::None,
        }
    }

    /// Drops a sort that the new protocol view has no column for (ports for Unix sockets, paths
    /// for TCP and UDP).
    fn sanitize(self, unix: bool) -> Self {
        match (self, unix) {
            (Self::LocalPort | Self::RemotePort | Self::Traffic, true) | (Self::Path, false) => {
                Self::None
            }
            _ => self,
        }
    }

    /// Short uppercase label shown in the header bar.
    fn label(self) -> &'static str {
        match self {
            Self::None => "DEFAULT",
            Self::LocalPort => "LOCAL-PORT",
            Self::RemotePort => "REMOTE-PORT",
            Self::Pid => "PID",
            Self::Path => "PATH",
            Self::Traffic => "TRAFFIC",
        }
    }
}

/// Sorts socket entries in place according to `mode`, breaking ties deterministically by `inode`.
fn sort_sockets(sockets: &mut [SocketEntry], proc_map: &InodeMap, mode: SortMode) {
    match mode {
        SortMode::None => {}
        SortMode::LocalPort => {
            sockets.sort_by(|a, b| {
                a.local_addr
                    .port()
                    .cmp(&b.local_addr.port())
                    .then_with(|| a.inode.cmp(&b.inode))
            });
        }
        SortMode::RemotePort => {
            sockets.sort_by(|a, b| {
                a.remote_addr
                    .port()
                    .cmp(&b.remote_addr.port())
                    .then_with(|| a.inode.cmp(&b.inode))
            });
        }
        SortMode::Path => {
            // `None` sorts after every path, so unnamed sockets come last.
            let path = |s: &SocketEntry| s.unix.as_ref().and_then(|u| u.path.clone());
            sockets.sort_by(|a, b| {
                match (path(a), path(b)) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (a, b) => b.is_some().cmp(&a.is_some()),
                }
                .then_with(|| a.inode.cmp(&b.inode))
            });
        }
        SortMode::Traffic => {
            let busy = |s: &SocketEntry| {
                s.traffic.map_or((0.0, 0), |t| {
                    let rate = t.rate.map_or(0.0, |r| r.down + r.up);
                    (rate, t.stats.bytes_received + t.stats.bytes_sent)
                })
            };
            sockets.sort_by(|a, b| {
                let (rate_a, total_a) = busy(a);
                let (rate_b, total_b) = busy(b);
                rate_b
                    .total_cmp(&rate_a)
                    .then(total_b.cmp(&total_a))
                    .then_with(|| a.inode.cmp(&b.inode))
            });
        }
        SortMode::Pid => {
            sockets.sort_by(|a, b| {
                // Map missing PIDs to `u32::MAX` so unowned/TIME-WAIT rows sit at the bottom.
                let pid_a = primary_owner(proc_map, a.inode).map_or(u32::MAX, |p| p.pid);
                let pid_b = primary_owner(proc_map, b.inode).map_or(u32::MAX, |p| p.pid);
                pid_a.cmp(&pid_b).then_with(|| a.inode.cmp(&b.inode))
            });
        }
    }
}

/// Descriptor for a `/proc/net/*` table file and its line parser.
struct SocketSource {
    /// Filesystem path to the `/proc/net/*` pseudo-file.
    path: &'static str,
    /// Parser function invoked for this socket table.
    parser: fn(&Path) -> io::Result<Vec<SocketEntry>>,
}

/// Collects IPv4/IPv6 TCP and UDP sockets in one sequential pass per tick.
fn load_all_sockets() -> io::Result<Vec<SocketEntry>> {
    let sources = [
        SocketSource {
            path: "/proc/net/tcp",
            parser: parse_proc_net_tcp,
        },
        SocketSource {
            path: "/proc/net/tcp6",
            parser: parse_proc_net_tcp6,
        },
        SocketSource {
            path: "/proc/net/udp",
            parser: parse_proc_net_udp,
        },
        SocketSource {
            path: "/proc/net/udp6",
            parser: parse_proc_net_udp6,
        },
        SocketSource {
            path: "/proc/net/raw",
            parser: parse_proc_net_raw,
        },
        SocketSource {
            path: "/proc/net/raw6",
            parser: parse_proc_net_raw6,
        },
        SocketSource {
            path: "/proc/net/unix",
            parser: parse_proc_net_unix,
        },
    ];

    let mut sockets = Vec::new();
    for source in sources {
        match (source.parser)(Path::new(source.path)) {
            Ok(mut entries) => sockets.append(&mut entries),
            // Optional protocol tables (such as IPv6 or UDP when disabled) may be absent.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    Ok(sockets)
}

/// Parses command-line flags from any string iterator for easy unit testing.
fn parse_args<I>(args: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = CliConfig::default();
    // Skip `args[0]` (executable name).
    let mut iter = args.into_iter().skip(1);

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--once" => cfg.once = true,
            "--json" => cfg.json = true,
            "--proto" => {
                let val = flag_value(&mut iter, "--proto")?;
                cfg.view.proto_filter = ProtoFilter::from_cli(&val).ok_or_else(|| {
                    format!("invalid --proto value '{val}': expected all, tcp, udp, raw, or unix")
                })?;
            }
            "--state" => {
                let val = flag_value(&mut iter, "--state")?;
                cfg.view.state_filter = SocketFilter::from_cli(&val).ok_or_else(|| {
                    format!(
                        "invalid --state value '{val}': expected all, established, connected, \
                         listen, close-wait, time-wait, or unconn"
                    )
                })?;
            }
            "--search" => cfg.view.search_query = flag_value(&mut iter, "--search")?,
            "--group" => cfg.view.grouped = true,
            "--numeric" | "-n" => cfg.view.numeric = true,
            "--resolve" | "-r" => cfg.view.resolve = true,
            "-d" | "--delay" => {
                let val = flag_value(&mut iter, arg.as_str())?;
                cfg.interval_ms = parse_delay(&val)?;
            }
            "--interval-ms" => {
                let val = flag_value(&mut iter, "--interval-ms")?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value '{val}'"))?;
                // Zero would cause `event::poll` to spin immediately with a zero timeout.
                if parsed == 0 {
                    return Err("--interval-ms must be greater than 0".to_string());
                }
                cfg.interval_ms = parsed;
            }
            // Stop parsing: help and version win over any other flags and are not errors.
            "--help" | "-h" => {
                cfg.help = true;
                return Ok(cfg);
            }
            "--version" | "-V" => {
                cfg.version = true;
                return Ok(cfg);
            }
            other => return Err(format!("unknown argument '{other}'\n{USAGE}")),
        }
    }

    // JSON keeps one stable shape, one object per socket; group it with jq instead.
    if cfg.json && cfg.view.grouped {
        return Err(
            "--group cannot be combined with --json (group the sockets with jq)".to_string(),
        );
    }

    // Reject combinations that can never match, such as `--proto udp --state listen`, rather
    // than printing an empty table with no explanation.
    if !cfg.view.state_filter.applies_to(cfg.view.proto_filter) {
        return Err(format!(
            "--state {} never matches --proto {} sockets",
            cfg.view
                .state_filter
                .label_for(cfg.view.proto_filter)
                .to_ascii_lowercase(),
            cfg.view.proto_filter.label().to_ascii_lowercase()
        ));
    }

    Ok(cfg)
}

/// Takes the value following `flag`, or explains that it is missing.
fn flag_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// Formats active sockets and matched process names into a plain-text table for `--once`.
fn format_socket_table(
    sockets: &[SocketEntry],
    proc_map: &InodeMap,
    names: Option<&services::ServiceNames>,
) -> String {
    // Size the address columns to the widest address (or host name) so every row stays aligned.
    let remote = |sock: &SocketEntry| {
        services::format_endpoint(
            names,
            sock.proto,
            sock.remote_addr,
            sock.remote_host.as_deref(),
        )
    };
    let w = address_column_width_named(sockets, names);
    let wr = w.max(
        sockets
            .iter()
            .map(|s| remote(s).chars().count())
            .max()
            .unwrap_or(0),
    );
    let mut out = String::new();
    out.push_str(&format!(
        "{:<6} {:<12} {:<w$} {:<wr$} {:<8} {}\n",
        "PROTO", "STATE", "LOCAL", "REMOTE", "PID", "PROCESS"
    ));
    // The rule spans every column up to and including the `PROCESS` heading.
    out.push_str(&format!("{}\n", "-".repeat(38 + w + wr)));

    for sock in sockets {
        // Kernel-held sockets (such as TIME-WAIT) or restricted PIDs may lack a mapping.
        let pid_str =
            primary_owner(proc_map, sock.inode).map_or("-".to_string(), |p| p.pid.to_string());
        let proc_name = owner_label(proc_map, sock.inode).unwrap_or_else(|| "-".to_string());

        out.push_str(&format!(
            "{:<6} {:<12} {:<w$} {:<wr$} {:<8} {}\n",
            sock.proto,
            display_state_for_proto(sock.proto, sock.state),
            services::format_addr(names, sock.proto, sock.local_addr),
            remote(sock),
            pid_str,
            proc_name,
        ));
    }

    out
}

/// Applies the `--proto`, `--state`, and `--search` filters to a one-shot snapshot.
fn filtered_snapshot(
    sockets: &[SocketEntry],
    proc_map: &InodeMap,
    view: &ViewOptions,
) -> Vec<SocketEntry> {
    let mut visible = apply_filters(
        sockets,
        proc_map,
        view.state_filter,
        view.proto_filter,
        &view.search_query,
    );
    if let Some(owner) = view.owner_filter {
        visible.retain(|entry| owner_key(proc_map, entry) == owner);
    }
    sort_sockets(&mut visible, proc_map, view.sort_mode);
    visible
}

/// The process group a socket belongs to: its primary owner's PID, or `None` without an owner.
fn owner_key(proc_map: &InodeMap, entry: &SocketEntry) -> GroupKey {
    primary_owner(proc_map, entry.inode).map(|p| p.pid)
}

/// `true` when the `NO_COLOR` environment variable is set to anything but an empty string, as the
/// convention at no-color.org asks.
fn no_color_requested() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
}

/// How long a notice such as "copied 10.0.0.1:443" stays in the header.
const NOTICE_DURATION: Duration = Duration::from_secs(2);

/// The text `y` (or `Y`, when `alternate`) copies from the selected row, with the header notice
/// confirming it; `Err` is a notice explaining why nothing was copied.
///
/// - Socket view: `y` copies the remote address, or the local one for a socket with no remote
///   end (listening or unconnected); `Y` copies the owner's PID.
/// - Process view: `y` copies the PID; `Y` copies the full command line.
fn copy_target(
    alternate: bool,
    selected_socket: Option<&SocketEntry>,
    selected_group: Option<&ProcessGroup>,
    proc_map: &InodeMap,
) -> Result<(String, String), &'static str> {
    const NO_OWNER: &str = "nothing to copy: the owner is hidden or kernel-held";
    if let Some(group) = selected_group {
        let pid = group.pid.ok_or(NO_OWNER)?;
        return Ok(if alternate {
            let command = group.cmdline.clone().unwrap_or_else(|| group.name.clone());
            (command, format!("copied the command of {}", group.name))
        } else {
            (pid.to_string(), format!("copied PID {pid}"))
        });
    }
    let entry = selected_socket.ok_or("nothing selected")?;
    if alternate {
        let pid = primary_owner(proc_map, entry.inode).ok_or(NO_OWNER)?.pid;
        return Ok((pid.to_string(), format!("copied PID {pid}")));
    }
    // A Unix socket's `y` copies its path.
    if let Some(unix) = &entry.unix {
        let path = unix
            .path
            .clone()
            .ok_or("nothing to copy: this socket has no path")?;
        let notice = format!("copied {path}");
        return Ok((path, notice));
    }
    let connected =
        !display_ip(entry.remote_addr).is_unspecified() || entry.remote_addr.port() != 0;
    let addr = format_socket_addr(if connected {
        entry.remote_addr
    } else {
        entry.local_addr
    });
    let notice = format!("copied {addr}");
    Ok((addr, notice))
}

/// Formats Unix sockets as a plain-text table for `--once --proto unix`. The path comes last so
/// long paths don't push the other columns apart.
fn format_unix_table(sockets: &[SocketEntry], proc_map: &InodeMap) -> String {
    let rows: Vec<[String; 5]> = sockets
        .iter()
        .map(|sock| {
            let unix = sock.unix.as_ref();
            [
                unix.map_or("-", |u| u.kind.as_str()).to_string(),
                display_state_for_proto(sock.proto, sock.state).to_string(),
                primary_owner(proc_map, sock.inode).map_or("-".to_string(), |p| p.pid.to_string()),
                owner_label(proc_map, sock.inode).unwrap_or_else(|| "-".to_string()),
                unix.and_then(|u| u.path.clone())
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    let process_width = rows
        .iter()
        .map(|row| row[3].chars().count())
        .max()
        .unwrap_or(0)
        .max("PROCESS".len());

    let mut out = format!(
        "{:<9} {:<13} {:<8} {:<process_width$} {}\n",
        "TYPE", "STATE", "PID", "PROCESS", "PATH"
    );
    out.push_str(&format!("{}\n", "-".repeat(33 + process_width + 4)));
    for [kind, state, pid, process, path] in rows {
        out.push_str(&format!(
            "{kind:<9} {state:<13} {pid:<8} {process:<process_width$} {path}\n"
        ));
    }
    out
}

/// Prints a single plain-text snapshot to stdout.
fn print_once(view: &ViewOptions) -> io::Result<()> {
    let (sockets, proc_map) = one_shot_snapshot(view)?;
    let rendered = if view.grouped {
        format_group_table(&group_by_process(&sockets, &proc_map))
    } else if view.proto_filter == ProtoFilter::Unix {
        format_unix_table(&sockets, &proc_map)
    } else {
        let names = (!view.numeric).then(services::system);
        format_socket_table(&sockets, &proc_map, names)
    };

    // Lock stdout for a single buffered write and flush before exiting.
    let mut stdout = io::stdout().lock();
    write!(stdout, "{rendered}")?;
    stdout.flush()
}

/// Prints a single JSON snapshot to stdout for scripts (see [`json::format_sockets_json`]).
fn print_json(view: &ViewOptions) -> io::Result<()> {
    let (sockets, proc_map) = one_shot_snapshot(view)?;
    let user_names = users::load_user_names(Path::new("/etc/passwd"));
    let names = (!view.numeric).then(services::system);
    let rendered = json::format_sockets_json(&sockets, &proc_map, &user_names, names);

    let mut stdout = io::stdout().lock();
    write!(stdout, "{rendered}")?;
    stdout.flush()
}

/// Restores normal terminal mode and leaves the alternate screen buffer.
fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        LeaveAlternateScreen
    )?;
    terminal.show_cursor()
}

/// Wraps the current panic hook so a panic restores the terminal before printing its message.
///
/// Without this, a panic inside the event loop skips `restore_terminal`, leaving the shell in raw
/// mode on the alternate screen with the panic message hidden.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Best effort only: errors here cannot be reported anywhere useful.
        let _ = disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            DisableMouseCapture,
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
        default_hook(info);
    }));
}

/// Runs the interactive TUI loop until the user quits (`q` or `Ctrl+C`) or an I/O error occurs.
fn run_tui(interval_ms: u64, view: ViewOptions) -> io::Result<()> {
    install_panic_hook();

    // Enter raw mode and alternate screen before starting the event loop.
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    // Mouse capture delivers scroll and click events; terminals still select text with Shift held.
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(&mut terminal, Duration::from_millis(interval_ms), view);

    // Always attempt cleanup even if `event_loop` returned an error.
    let cleanup_res = restore_terminal(&mut terminal);
    result.and(cleanup_res)
}

/// Adjusts the selected row index so it stays valid for a slice of length `len`.
fn clamp_selection(table_state: &mut TableState, len: usize) {
    if len == 0 {
        table_state.select(None);
        return;
    }

    match table_state.selected() {
        Some(idx) if idx >= len => table_state.select(Some(len - 1)),
        Some(_) => {}
        // Select the first row automatically when a non-empty list has no selection yet.
        None => table_state.select(Some(0)),
    }
}

/// Moves row selection up or down by `delta` (`+1` down, `-1` up) within `0..len`.
fn move_selection(table_state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        table_state.select(None);
        return;
    }

    let current = table_state.selected().unwrap_or(0) as isize;
    // Clamp into `0..len` so holding `j`/`k` or arrow keys never wraps or out-of-bounds indices.
    let next = (current + delta).clamp(0, (len - 1) as isize) as usize;
    table_state.select(Some(next));
}

/// Returns `true` when `entry` matches `query` (case-insensitive) across process, address, port, proto, or state.
fn matches_search(entry: &SocketEntry, proc_map: &InodeMap, query: &str) -> bool {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }

    // Match any process sharing the socket, not just the one shown in the table.
    let proc_match = proc_map.get(&entry.inode).is_some_and(|owners| {
        owners.iter().any(|info| {
            info.name.to_ascii_lowercase().contains(&needle)
                || info.pid.to_string().contains(&needle)
        })
    });

    let state_str = display_state_for_proto(entry.proto, entry.state).to_ascii_lowercase();
    // Unix sockets match on their path and type instead of addresses and ports.
    if let Some(unix) = &entry.unix {
        return proc_match
            || unix
                .path
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().contains(&needle))
            || unix.kind.as_str().contains(&needle)
            || entry.proto.contains(&needle)
            || state_str.contains(&needle);
    }

    let local_ip = entry.local_addr.ip().to_string().to_ascii_lowercase();
    let remote_ip = entry.remote_addr.ip().to_string().to_ascii_lowercase();
    let local_port = entry.local_addr.port().to_string();
    let remote_port = entry.remote_addr.port().to_string();

    // Host names, when looked up (`r`).
    if entry
        .remote_host
        .as_deref()
        .is_some_and(|host| host.to_ascii_lowercase().contains(&needle))
    {
        return true;
    }

    // Service names, such as `https` for port 443, whether or not the table shows them.
    let names = services::system();
    let service_match = [entry.local_addr.port(), entry.remote_addr.port()]
        .into_iter()
        .filter_map(|port| names.name(entry.proto, port))
        .any(|name| name.to_ascii_lowercase().contains(&needle));

    // Match exact port numbers so e.g. `"80"` does not falsely match port `"8080"`.
    proc_match
        || service_match
        || local_ip.contains(&needle)
        || remote_ip.contains(&needle)
        || local_port == needle
        || remote_port == needle
        || entry.proto.to_ascii_lowercase().contains(&needle)
        || state_str.contains(&needle)
}

/// Returns a cloned list of sockets matching `state_filter`, `proto_filter`, and `search_query`.
fn apply_filters(
    sockets: &[SocketEntry],
    proc_map: &InodeMap,
    state_filter: SocketFilter,
    proto_filter: ProtoFilter,
    search_query: &str,
) -> Vec<SocketEntry> {
    sockets
        .iter()
        .filter(|entry| {
            state_filter.matches(entry)
                && proto_filter.matches(entry)
                && matches_search(entry, proc_map, search_query)
        })
        .cloned()
        .collect()
}

/// Filter, search, and sort settings that decide which sockets are visible and in what order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ViewOptions {
    /// Active socket state filter (`f`).
    state_filter: SocketFilter,
    /// Active protocol filter (`p`).
    proto_filter: ProtoFilter,
    /// Live search query (`/`); empty when no search is applied.
    search_query: String,
    /// Active sort mode (`s`).
    sort_mode: SortMode,
    /// Shows one row per process instead of one per socket (`P`, `--group`).
    grouped: bool,
    /// Narrows the socket list to one process's sockets (`Enter` on a process; `Esc` clears).
    owner_filter: Option<GroupKey>,
    /// Shows port numbers instead of service names (`n`, `--numeric`).
    numeric: bool,
    /// Hides the TRAFFIC column (`t`).
    hide_traffic: bool,
    /// Shows host names for remote addresses (`r`, `--resolve`).
    resolve: bool,
    /// Order of the process view (`s` there).
    group_sort: GroupSort,
}

impl Default for ViewOptions {
    /// Starts unfiltered, unsearched, and in kernel order.
    fn default() -> Self {
        Self {
            state_filter: SocketFilter::All,
            proto_filter: ProtoFilter::All,
            search_query: String::new(),
            sort_mode: SortMode::None,
            grouped: false,
            owner_filter: None,
            numeric: false,
            hide_traffic: false,
            resolve: false,
            group_sort: GroupSort::Sockets,
        }
    }
}

/// Rebuilds the visible rows from `all_sockets` using `view`, keeping the cursor on the same socket.
///
/// `previous` is the row list the current selection index refers to. If the selected socket is
/// still visible it stays selected at its new row; if it closed or was filtered out, the row index
/// is kept and clamped into bounds.
fn refresh_visible_sockets(
    all_sockets: &[SocketEntry],
    proc_map: &InodeMap,
    view: &ViewOptions,
    previous: &[SocketEntry],
    table_state: &mut TableState,
) -> Vec<SocketEntry> {
    // Remember which socket the cursor is on before the row list changes underneath it.
    let selected_key = table_state
        .selected()
        .and_then(|idx| previous.get(idx))
        .map(socket_key);

    let visible = filtered_snapshot(all_sockets, proc_map, view);

    let new_pos =
        selected_key.and_then(|key| visible.iter().position(|entry| socket_key(entry) == key));
    match new_pos {
        Some(pos) => table_state.select(Some(pos)),
        // Keep the cursor inside bounds whenever filtering or live refresh shrinks the row count.
        None => clamp_selection(table_state, visible.len()),
    }
    visible
}

/// Where to put the cursor after switching between the socket and process views.
enum Reselect {
    /// On this process's row in the process view.
    Group(GroupKey),
    /// On the first socket this process owns, in the socket view.
    FirstOwnedBy(GroupKey),
    /// On the first row.
    First,
}

/// Rebuilds the visible sockets and, in the process view, the process groups, keeping the cursor
/// on the same socket or process when it is still there.
fn rebuild_view(
    all_sockets: &[SocketEntry],
    proc_map: &InodeMap,
    view: &ViewOptions,
    sockets: &mut Vec<SocketEntry>,
    groups: &mut Vec<ProcessGroup>,
    table_state: &mut TableState,
) {
    if view.grouped {
        let selected = table_state
            .selected()
            .and_then(|idx| groups.get(idx))
            .map(ProcessGroup::key);
        *sockets = filtered_snapshot(all_sockets, proc_map, view);
        *groups = group_by_process(sockets, proc_map);
        sort_groups(groups, view.group_sort);
        select_group(table_state, groups, selected);
    } else {
        *sockets = refresh_visible_sockets(all_sockets, proc_map, view, sockets, table_state);
        groups.clear();
    }
}

/// Selects the row of the process `key`, or keeps the cursor in bounds when it is gone.
fn select_group(table_state: &mut TableState, groups: &[ProcessGroup], key: Option<GroupKey>) {
    match key.and_then(|k| groups.iter().position(|g| g.key() == k)) {
        Some(pos) => table_state.select(Some(pos)),
        None => clamp_selection(table_state, groups.len()),
    }
}

/// Moves the cursor as `reselect` asks after a switch between views.
fn apply_reselect(
    reselect: Reselect,
    table_state: &mut TableState,
    sockets: &[SocketEntry],
    groups: &[ProcessGroup],
    proc_map: &InodeMap,
) {
    match reselect {
        Reselect::Group(key) => select_group(table_state, groups, Some(key)),
        Reselect::FirstOwnedBy(key) => {
            let pos = sockets.iter().position(|s| owner_key(proc_map, s) == key);
            table_state.select(pos.or((!sockets.is_empty()).then_some(0)));
        }
        Reselect::First => table_state.select((!sockets.is_empty()).then_some(0)),
    }
}

/// Header label for a process the socket list is narrowed to, such as `firefox (3795)`.
fn owner_filter_label(group: &ProcessGroup) -> String {
    match group.pid {
        Some(pid) => format!("{} ({pid})", group.name),
        None => "(no owner)".to_string(),
    }
}

/// Reads all socket tables and the inode-to-process map in one go.
fn load_snapshot(meter: &mut diag::TrafficMeter) -> io::Result<(Vec<SocketEntry>, InodeMap)> {
    let mut sockets = load_all_sockets()?;
    let proc_map = build_inode_map()?;
    fill_unix_uids(&mut sockets, &proc_map);
    fill_diagnostics(&mut sockets, meter, Instant::now());
    Ok((sockets, proc_map))
}

/// Sets each connection's remote host name from `resolver`, starting lookups for addresses not
/// seen before; with no resolver (host names off), clears them.
fn fill_hosts(sockets: &mut [SocketEntry], mut resolver: Option<&mut resolve::Resolver>) {
    for sock in sockets.iter_mut() {
        sock.remote_host = match (&mut resolver, &sock.unix) {
            (Some(resolver), None) => resolver
                .name(display_ip(sock.remote_addr))
                .map(str::to_string),
            _ => None,
        };
    }
}

/// The filtered sockets for `--once` and `--json`, with host names when asked for. A search
/// may match host names, so then every socket is looked up before filtering; otherwise only
/// the ones printed.
fn one_shot_snapshot(view: &ViewOptions) -> io::Result<(Vec<SocketEntry>, InodeMap)> {
    let (mut all_sockets, proc_map) = load_snapshot(&mut diag::TrafficMeter::default())?;
    if view.resolve && !view.search_query.trim().is_empty() {
        resolve_once(&mut all_sockets);
    }
    let mut sockets = filtered_snapshot(&all_sockets, &proc_map, view);
    if view.resolve && view.search_query.trim().is_empty() {
        resolve_once(&mut sockets);
    }
    Ok((sockets, proc_map))
}

/// Widest REMOTE text with host names, up to [`MAX_HOST_WIDTH`].
fn host_column_width(sockets: &[SocketEntry], names: Option<&services::ServiceNames>) -> usize {
    sockets
        .iter()
        .filter_map(|s| {
            let host = s.remote_host.as_deref()?;
            Some(
                services::format_endpoint(names, s.proto, s.remote_addr, Some(host))
                    .chars()
                    .count(),
            )
        })
        .max()
        .unwrap_or(0)
        .min(MAX_HOST_WIDTH)
}

/// Longest REMOTE column the TUI makes room for; longer host names keep their end.
const MAX_HOST_WIDTH: usize = 60;

/// Looks up the remote host names of `sockets` and waits for them, for one-shot output.
fn resolve_once(sockets: &mut [SocketEntry]) {
    let mut resolver = resolve::Resolver::new();
    let ips: Vec<_> = sockets
        .iter()
        .filter(|s| s.unix.is_none())
        .map(|s| display_ip(s.remote_addr))
        .collect();
    resolver.resolve_all(ips, ONE_SHOT_RESOLVE_TIMEOUT);
    fill_hosts(sockets, Some(&mut resolver));
}

/// How long `--once --resolve` and `--json --resolve` wait for host names before printing.
const ONE_SHOT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// Adds what `/proc/net` lacks, from the kernel's socket diagnostics: TCP traffic (speeds from
/// `meter`'s previous snapshot) and the peer of each connected Unix socket.
fn fill_diagnostics(sockets: &mut [SocketEntry], meter: &mut diag::TrafficMeter, now: Instant) {
    let traffic = meter.update(diag::tcp_stats(), now);
    let peers = diag::unix_peers();
    for sock in sockets.iter_mut() {
        if let Some(unix) = &mut sock.unix {
            unix.peer = peers.get(&sock.inode).copied();
        } else if sock.proto.starts_with("tcp") {
            sock.traffic = traffic.get(&sock.inode).copied();
        }
    }
}

/// Gives each Unix socket its owning process's user: `/proc/net/unix` has no UID column.
/// Sockets whose owner is hidden keep `None`.
fn fill_unix_uids(sockets: &mut [SocketEntry], proc_map: &InodeMap) {
    let mut uids: HashMap<u32, Option<u32>> = HashMap::new();
    for sock in sockets.iter_mut().filter(|s| s.unix.is_some()) {
        if let Some(owner) = primary_owner(proc_map, sock.inode) {
            sock.uid = *uids
                .entry(owner.pid)
                .or_insert_with(|| proc_map::process_uid(owner.pid));
        }
    }
}

/// Rows the selection moves per scroll-wheel step.
const MOUSE_SCROLL_ROWS: isize = 3;

/// How long a newly opened connection stays marked in the table.
const NEW_SOCKET_HIGHLIGHT: Duration = Duration::from_secs(3);

/// Remembers which sockets each refresh added, so the table can mark new connections briefly.
struct NewSockets {
    /// Every socket in the latest snapshot.
    seen: HashSet<SocketKey>,
    /// When each recently added socket first appeared; pruned once its highlight has expired.
    first_seen: HashMap<SocketKey, Instant>,
}

impl NewSockets {
    /// Starts from the launch snapshot. Those sockets already existed, so none of them is new:
    /// otherwise every row would light up at launch.
    fn new(initial: &[SocketEntry]) -> Self {
        Self {
            seen: initial.iter().map(socket_key).collect(),
            first_seen: HashMap::new(),
        }
    }

    /// Records a fresh snapshot taken at `now`, marking sockets that were not in the last one.
    fn update(&mut self, sockets: &[SocketEntry], now: Instant) {
        let current: HashSet<SocketKey> = sockets.iter().map(socket_key).collect();
        for key in current.difference(&self.seen) {
            self.first_seen.insert(*key, now);
        }
        // Forget closed sockets and expired highlights so the map stays small.
        self.first_seen.retain(|key, first| {
            current.contains(key) && now.duration_since(*first) < NEW_SOCKET_HIGHLIGHT
        });
        self.seen = current;
    }

    /// Returns the sockets still within their highlight window at `now`.
    fn highlighted(&self, now: Instant) -> HashSet<SocketKey> {
        self.first_seen
            .iter()
            .filter(|(_, first)| now.duration_since(**first) < NEW_SOCKET_HIGHLIGHT)
            .map(|(key, _)| *key)
            .collect()
    }
}

/// Speeds kept for each connection and process, one per refresh: a minute at the default
/// interval.
const HISTORY_LEN: usize = 60;

/// Recent speeds of each connection (by inode) and each process, for the inspector's graph.
#[derive(Default)]
struct TrafficHistory {
    sockets: HashMap<u64, VecDeque<diag::Rate>>,
    groups: HashMap<GroupKey, VecDeque<diag::Rate>>,
}

impl TrafficHistory {
    /// Adds this refresh's speeds, and forgets connections and processes that are gone.
    fn record(&mut self, sockets: &[SocketEntry], proc_map: &InodeMap) {
        let mut group_now: HashMap<GroupKey, diag::Rate> = HashMap::new();
        let mut seen = HashSet::new();
        for sock in sockets {
            let Some(rate) = sock.traffic.and_then(|t| t.rate) else {
                continue;
            };
            seen.insert(sock.inode);
            push_capped(self.sockets.entry(sock.inode).or_default(), rate);
            let total = group_now.entry(owner_key(proc_map, sock)).or_default();
            total.down += rate.down;
            total.up += rate.up;
        }
        self.sockets.retain(|inode, _| seen.contains(inode));
        self.groups.retain(|key, _| group_now.contains_key(key));
        for (key, rate) in group_now {
            push_capped(self.groups.entry(key).or_default(), rate);
        }
    }
}

fn push_capped(samples: &mut VecDeque<diag::Rate>, rate: diag::Rate) {
    if samples.len() == HISTORY_LEN {
        samples.pop_front();
    }
    samples.push_back(rate);
}

/// How often to check for host names while lookups are out.
const HOST_NAME_POLL: Duration = Duration::from_millis(250);

/// How long the hidden-owners hint stays in the header after launch.
const HIDDEN_OWNER_HINT_DURATION: Duration = Duration::from_secs(5);

/// Returns the hidden-owner count to show in the header, or `None` once the launch hint has
/// expired, when nothing is hidden, or when running as root (where `sudo` would not help).
fn hidden_owner_hint(count: usize, since_launch: Duration, as_root: bool) -> Option<usize> {
    (count > 0 && !as_root && since_launch < HIDDEN_OWNER_HINT_DURATION).then_some(count)
}

/// Polls keyboard input and refreshes `/proc` socket snapshots on a fixed cadence.
fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    interval: Duration,
    // Starting filters from `--proto`, `--state`, and `--search`.
    mut view: ViewOptions,
) -> io::Result<()> {
    // The first load stays fatal: with no snapshot at all there is nothing useful to show.
    // Turns each refresh's TCP byte counters into speeds.
    let mut meter = diag::TrafficMeter::default();
    let (mut all_sockets, mut proc_map) = load_snapshot(&mut meter)?;
    // Host name lookups, started only once host names are turned on (`r`, `--resolve`).
    let mut resolver = view.resolve.then(resolve::Resolver::new);
    fill_hosts(&mut all_sockets, resolver.as_mut());
    // Recent speeds for the inspector's graph.
    let mut history = TrafficHistory::default();
    let mut searching = false;
    let mut paused = false;
    let mut last_tick = Instant::now();
    let mut table_state = TableState::default();
    let mut show_inspector = false;
    // The `?` key list, drawn over the table; any key closes it.
    let mut show_help = false;
    // Message from the most recent failed refresh; cleared by the next successful one.
    let mut refresh_error: Option<String> = None;
    // Loaded once: local accounts rarely change while sockettop is open.
    let user_names = users::load_user_names(Path::new("/etc/passwd"));
    // Table rows visible on screen, reported by each draw; the step size for `PgUp` / `PgDn`.
    let mut table_layout = TableLayout::default();
    // Address column width: only ever grows, so columns don't jump sideways each refresh as
    // connections open and close. Measured over all sockets, so filtering doesn't change it.
    let names = |view: &ViewOptions| (!view.numeric).then(services::system);
    let mut addr_width = address_column_width_named(&all_sockets, names(&view));
    // REMOTE's width with host names: also only grows, until host names are turned off.
    let mut remote_width = addr_width;
    // For the brief hidden-owners hint and the inspector's explanation of `-` rows.
    let launched = Instant::now();
    let as_root = users::running_as_root();
    let mut new_sockets = NewSockets::new(&all_sockets);
    let no_color = no_color_requested();
    // Header message after `y` / `Y`, with when it was set; cleared after `NOTICE_DURATION`.
    let mut notice: Option<(String, Instant)> = None;

    let mut visible_sockets = Vec::new();
    // One row per process in the `P` view; empty in the socket view.
    let mut visible_groups: Vec<ProcessGroup> = Vec::new();
    // Header label for the process the socket list is narrowed to after `Enter`.
    let mut owner_label: Option<String> = None;
    rebuild_view(
        &all_sockets,
        &proc_map,
        &view,
        &mut visible_sockets,
        &mut visible_groups,
        &mut table_state,
    );

    loop {
        if notice
            .as_ref()
            .is_some_and(|(_, set)| set.elapsed() >= NOTICE_DURATION)
        {
            notice = None;
        }
        let highlighted = new_sockets.highlighted(Instant::now());
        remote_width = if view.resolve {
            remote_width
                .max(addr_width)
                .max(host_column_width(&all_sockets, names(&view)))
        } else {
            addr_width
        };
        terminal.draw(|frame| {
            let selected = table_state.selected();
            let (selected_socket, selected_group) = if view.grouped {
                (None, selected.and_then(|idx| visible_groups.get(idx)))
            } else {
                (selected.and_then(|idx| visible_sockets.get(idx)), None)
            };

            let snap = UiSnapshot {
                sockets: &visible_sockets,
                proc_map: &proc_map,
                user_names: &user_names,
                interval_ms: interval.as_millis() as u64,
                paused,
                filter_label: view.state_filter.label_for(view.proto_filter),
                proto_label: view.proto_filter.label(),
                sort_label: if view.grouped {
                    view.group_sort.label()
                } else {
                    view.sort_mode.label()
                },
                search_query: &view.search_query,
                searching,
                show_inspector,
                selected_socket,
                refresh_error: refresh_error.as_deref(),
                addr_width,
                // Counted over every TCP and UDP socket, not just the filtered rows.
                hidden_owner_hint: hidden_owner_hint(
                    count_hidden_owners(
                        &proc_map,
                        all_sockets
                            .iter()
                            .filter(|s| s.unix.is_none())
                            .map(|s| s.inode),
                    ),
                    launched.elapsed(),
                    as_root,
                ),
                as_root,
                new_sockets: &highlighted,
                groups: view.grouped.then_some(visible_groups.as_slice()),
                selected_group,
                owner_filter: owner_label.as_deref(),
                no_color,
                notice: notice.as_ref().map(|(text, _)| text.as_str()),
                unix_view: view.proto_filter == ProtoFilter::Unix,
                services: names(&view),
                show_help,
                show_traffic: !view.hide_traffic,
                history: match (selected_socket, selected_group) {
                    (Some(sock), _) => history.sockets.get(&sock.inode),
                    (None, Some(group)) => history.groups.get(&group.key()),
                    _ => None,
                },
                history_span: interval * HISTORY_LEN as u32,
                remote_width,
                peer_path: selected_socket
                    .and_then(|sock| sock.unix.as_ref()?.peer)
                    .and_then(|peer| all_sockets.iter().find(|s| s.inode == peer))
                    .and_then(|peer| peer.unix.as_ref()?.path.as_deref()),
            };
            table_layout = draw_ui(frame, &snap, &mut table_state);
        })?;

        // Poll only for the remaining time until the next scheduled refresh tick.
        let elapsed = last_tick.elapsed();
        let mut timeout = interval.saturating_sub(elapsed);
        // Wake up in time to take a notice down, even with a long refresh interval.
        if let Some((_, set)) = &notice {
            timeout = timeout.min(NOTICE_DURATION.saturating_sub(set.elapsed()));
        }
        // Check back soon for host names still being looked up.
        if view.resolve && resolver.as_ref().is_some_and(resolve::Resolver::waiting) {
            timeout = timeout.min(HOST_NAME_POLL);
        }

        // Rows in the current view, for moving the cursor.
        let row_count = if view.grouped {
            visible_groups.len()
        } else {
            visible_sockets.len()
        };

        let event = if event::poll(timeout)? {
            Some(event::read()?)
        } else {
            None
        };

        // Show host names as their lookups come back.
        if view.resolve
            && let Some(resolver) = resolver.as_mut()
            && resolver.collect()
        {
            fill_hosts(&mut all_sockets, Some(resolver));
            rebuild_view(
                &all_sockets,
                &proc_map,
                &view,
                &mut visible_sockets,
                &mut visible_groups,
                &mut table_state,
            );
        }

        // The scroll wheel moves the selection; a left click selects the row under the pointer.
        // A click closes the help overlay instead of selecting the row underneath it.
        if show_help
            && let Some(Event::Mouse(mouse)) = event
            && let MouseEventKind::Down(_) = mouse.kind
        {
            show_help = false;
        } else if let Some(Event::Mouse(mouse)) = event
            && !show_help
        {
            match mouse.kind {
                MouseEventKind::ScrollDown => {
                    move_selection(&mut table_state, row_count, MOUSE_SCROLL_ROWS);
                }
                MouseEventKind::ScrollUp => {
                    move_selection(&mut table_state, row_count, -MOUSE_SCROLL_ROWS);
                }
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(index) = clicked_row(
                        table_layout.area,
                        table_state.offset(),
                        row_count,
                        mouse.column,
                        mouse.row,
                    ) {
                        table_state.select(Some(index));
                    }
                }
                _ => {}
            }
        }

        if let Some(Event::Key(key)) = event
            && key.kind == KeyEventKind::Press
        {
            // Set by any key that changes filters, search, or sort so rows are rebuilt once below.
            let mut view_changed = false;
            // Where the cursor goes after switching between the socket and process views.
            let mut reselect: Option<Reselect> = None;

            if show_help {
                // Any key closes the help overlay, and does nothing else.
                show_help = false;
            } else if searching {
                // Route keystrokes to search input editing while `/` search mode is active.
                match key.code {
                    KeyCode::Esc => {
                        view.search_query.clear();
                        searching = false;
                        view_changed = true;
                    }
                    KeyCode::Enter => {
                        searching = false;
                    }
                    KeyCode::Backspace => {
                        view.search_query.pop();
                        view_changed = true;
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        view.search_query.push(c);
                        view_changed = true;
                    }
                    _ => {}
                }
            } else {
                // Handle global navigation, filter, sort, inspector, and quit commands.
                match key.code {
                    KeyCode::Char('q') => return Ok(()),
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Ok(());
                    }
                    KeyCode::Char('/') => {
                        searching = true;
                    }
                    KeyCode::Esc if !view.search_query.is_empty() => {
                        view.search_query.clear();
                        view_changed = true;
                    }
                    // After `Enter` on a process, `Esc` goes back to all sockets.
                    KeyCode::Esc if view.owner_filter.is_some() => {
                        view.owner_filter = None;
                        owner_label = None;
                        view_changed = true;
                    }
                    // `P` switches between one row per socket and one row per process.
                    KeyCode::Char('P') => {
                        if view.grouped {
                            let key = table_state
                                .selected()
                                .and_then(|idx| visible_groups.get(idx))
                                .map(ProcessGroup::key);
                            view.grouped = false;
                            reselect = Some(key.map_or(Reselect::First, Reselect::FirstOwnedBy));
                        } else {
                            // Open the process view on the selected socket's process.
                            let key = table_state
                                .selected()
                                .and_then(|idx| visible_sockets.get(idx))
                                .map(|entry| owner_key(&proc_map, entry));
                            view.grouped = true;
                            view.owner_filter = None;
                            owner_label = None;
                            reselect = key.map(Reselect::Group);
                        }
                        table_state.select(None);
                        view_changed = true;
                    }
                    // `Enter` on a process lists just its sockets.
                    KeyCode::Enter if view.grouped => {
                        if let Some(group) = table_state
                            .selected()
                            .and_then(|idx| visible_groups.get(idx))
                        {
                            view.owner_filter = Some(group.key());
                            owner_label = Some(owner_filter_label(group));
                            view.grouped = false;
                            reselect = Some(Reselect::First);
                            table_state.select(None);
                            view_changed = true;
                        }
                    }
                    KeyCode::Char(' ') => paused = !paused,
                    KeyCode::Char('f') => {
                        view.state_filter = view.state_filter.next_for_proto(view.proto_filter);
                        view_changed = true;
                    }
                    KeyCode::Char('p') => {
                        view.proto_filter = view.proto_filter.next();
                        view.state_filter = view.state_filter.sanitize_for_proto(view.proto_filter);
                        view.sort_mode = view
                            .sort_mode
                            .sanitize(view.proto_filter == ProtoFilter::Unix);
                        view.group_sort = view
                            .group_sort
                            .sanitize(view.proto_filter == ProtoFilter::Unix);
                        view_changed = true;
                    }
                    // `s` sorts the socket view, or the process view in its own orders.
                    KeyCode::Char('s') if !view.grouped => {
                        view.sort_mode =
                            view.sort_mode.next(view.proto_filter == ProtoFilter::Unix);
                        view_changed = true;
                    }
                    KeyCode::Char('s') => {
                        view.group_sort =
                            view.group_sort.next(view.proto_filter == ProtoFilter::Unix);
                        view_changed = true;
                    }
                    // `k` moves up and `j` moves down, as in vim and less.
                    KeyCode::Up | KeyCode::Char('k') => {
                        move_selection(&mut table_state, row_count, -1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        move_selection(&mut table_state, row_count, 1);
                    }
                    KeyCode::PageUp => {
                        move_selection(
                            &mut table_state,
                            row_count,
                            -(table_layout.page_rows as isize),
                        );
                    }
                    KeyCode::PageDown => {
                        move_selection(
                            &mut table_state,
                            row_count,
                            table_layout.page_rows as isize,
                        );
                    }
                    // Jump by the full row count; `move_selection` clamps to the first or last row.
                    KeyCode::Home | KeyCode::Char('g') => {
                        let len = row_count;
                        move_selection(&mut table_state, len, -(len as isize));
                    }
                    KeyCode::End | KeyCode::Char('G') => {
                        let len = row_count;
                        move_selection(&mut table_state, len, len as isize);
                    }
                    KeyCode::Char('i') => {
                        show_inspector = !show_inspector;
                    }
                    // `n` switches between service names (`:https`) and port numbers (`:443`).
                    KeyCode::Char('n') => {
                        view.numeric = !view.numeric;
                        addr_width =
                            addr_width.max(address_column_width_named(&all_sockets, names(&view)));
                    }
                    KeyCode::Char('?') => show_help = true,
                    // `t` shows or hides live traffic, for a calmer table.
                    KeyCode::Char('t') => view.hide_traffic = !view.hide_traffic,
                    // `r` turns host names for remote addresses on and off. Lookups go to the
                    // DNS server, so they only start once asked for.
                    KeyCode::Char('r') => {
                        view.resolve = !view.resolve;
                        if view.resolve {
                            let resolver = resolver.get_or_insert_with(resolve::Resolver::new);
                            fill_hosts(&mut all_sockets, Some(resolver));
                            notice = Some((
                                "host names on: remote addresses are looked up via DNS".to_string(),
                                Instant::now(),
                            ));
                        } else {
                            fill_hosts(&mut all_sockets, None);
                        }
                        view_changed = true;
                    }
                    // `y` copies the address (or PID in the process view), `Y` the PID (or
                    // command line), through the terminal's clipboard support (OSC 52).
                    KeyCode::Char(c @ ('y' | 'Y')) => {
                        let selected = table_state.selected();
                        let (socket, group) = if view.grouped {
                            (None, selected.and_then(|idx| visible_groups.get(idx)))
                        } else {
                            (selected.and_then(|idx| visible_sockets.get(idx)), None)
                        };
                        let message = match copy_target(c == 'Y', socket, group, &proc_map) {
                            Ok((text, message)) => {
                                let backend = terminal.backend_mut();
                                backend.write_all(clipboard::osc52(&text).as_bytes())?;
                                backend.flush()?;
                                message
                            }
                            Err(reason) => reason.to_string(),
                        };
                        notice = Some((message, Instant::now()));
                    }
                    _ => {}
                }
            }

            if view_changed {
                rebuild_view(
                    &all_sockets,
                    &proc_map,
                    &view,
                    &mut visible_sockets,
                    &mut visible_groups,
                    &mut table_state,
                );
                if let Some(reselect) = reselect {
                    apply_reselect(
                        reselect,
                        &mut table_state,
                        &visible_sockets,
                        &visible_groups,
                        &proc_map,
                    );
                }
            }
        }

        if last_tick.elapsed() >= interval {
            // Reset `last_tick` every interval even while paused so unpausing starts a fresh period.
            last_tick = Instant::now();
            if !paused {
                match load_snapshot(&mut meter) {
                    Ok((sockets, map)) => {
                        all_sockets = sockets;
                        proc_map = map;
                        fill_hosts(&mut all_sockets, resolver.as_mut().filter(|_| view.resolve));
                        history.record(&all_sockets, &proc_map);
                        refresh_error = None;
                        addr_width =
                            addr_width.max(address_column_width_named(&all_sockets, names(&view)));
                        new_sockets.update(&all_sockets, Instant::now());
                        rebuild_view(
                            &all_sockets,
                            &proc_map,
                            &view,
                            &mut visible_sockets,
                            &mut visible_groups,
                            &mut table_state,
                        );
                    }
                    // Keep showing the last good snapshot and report the failure in the header;
                    // a transient `/proc` error should not end the session.
                    Err(err) => refresh_error = Some(err.to_string()),
                }
            }
        }
    }
}

/// Parses a `--delay` in seconds, such as `0.5` or `2`, into milliseconds. Anything that rounds to
/// under a millisecond is refused: it would make the view redraw without pause.
fn parse_delay(val: &str) -> Result<u64, String> {
    let secs: f64 = val
        .parse()
        .ok()
        .filter(|s: &f64| s.is_finite())
        .ok_or_else(|| format!("invalid --delay value '{val}' (seconds, such as 0.5)"))?;
    let ms = (secs * 1000.0).round();
    if ms < 1.0 {
        return Err("--delay must be at least 0.001 seconds".to_string());
    }
    // Over a day is surely a mistake, and keeps the conversion in range.
    if ms > 86_400_000.0 {
        return Err("--delay must be at most 86400 seconds".to_string());
    }
    Ok(ms as u64)
}

/// Parses CLI arguments and runs either the one-shot stdout mode or the interactive TUI.
fn main() {
    let cfg = match parse_args(std::env::args()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            // Exit code `2` signals invalid CLI usage.
            std::process::exit(2);
        }
    };

    if cfg.help {
        println!("{USAGE}");
        return;
    }
    if cfg.version {
        println!("sockettop {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let run_res = if cfg.json {
        print_json(&cfg.view)
    } else if cfg.once {
        print_once(&cfg.view)
    } else {
        run_tui(cfg.interval_ms, cfg.view)
    };

    if let Err(err) = run_res {
        eprintln!("error: {err}");
        // Exit code `1` signals runtime/I/O failures during snapshot or TUI execution.
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_map::ProcessInfo;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    // Build a baseline loopback TCP socket fixture for filter, sort, and search tests.
    fn sample_socket(port: u16, state: TcpState, inode: u64) -> SocketEntry {
        SocketEntry {
            proto: "tcp",
            local_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)),
            remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 0)),
            state,
            uid: Some(1000),
            inode,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        }
    }

    #[test]
    fn parses_cli_flags_cleanly() {
        let args = vec![
            "sockettop".to_string(),
            "--once".to_string(),
            "--interval-ms".to_string(),
            "500".to_string(),
        ];
        let cfg = parse_args(args).expect("expected valid CLI args");
        assert_eq!(
            cfg,
            CliConfig {
                once: true,
                interval_ms: 500,
                ..CliConfig::default()
            }
        );
    }

    #[test]
    fn marks_only_sockets_that_appear_after_launch_for_a_few_seconds() {
        let t0 = Instant::now();
        let a = sample_socket(1000, TcpState::Listen, 1);
        let b = sample_socket(2000, TcpState::Established, 2);
        let c = sample_socket(3000, TcpState::Established, 3);

        // Sockets present at launch are never marked.
        let mut tracker = NewSockets::new(std::slice::from_ref(&a));
        assert!(tracker.highlighted(t0).is_empty());

        // `b` opens one second later and is marked.
        let t1 = t0 + Duration::from_secs(1);
        tracker.update(&[a.clone(), b.clone()], t1);
        assert_eq!(tracker.highlighted(t1), HashSet::from([socket_key(&b)]));

        // `c` opens two seconds after that; `b` is still within its window.
        let t3 = t1 + Duration::from_secs(2);
        tracker.update(&[a.clone(), b.clone(), c.clone()], t3);
        assert_eq!(tracker.highlighted(t3).len(), 2);

        // Once `b`'s three seconds are up only `c` remains marked.
        let t4 = t1 + NEW_SOCKET_HIGHLIGHT;
        assert_eq!(tracker.highlighted(t4), HashSet::from([socket_key(&c)]));

        // A socket that closes and reopens counts as new again.
        let t5 = t4 + Duration::from_secs(10);
        tracker.update(std::slice::from_ref(&b), t5);
        tracker.update(&[a.clone(), b.clone()], t5 + Duration::from_secs(1));
        assert_eq!(
            tracker.highlighted(t5 + Duration::from_secs(1)),
            HashSet::from([socket_key(&a)])
        );
    }

    #[test]
    fn hidden_owner_hint_is_brief_and_never_for_root() {
        let early = Duration::from_secs(1);
        assert_eq!(hidden_owner_hint(12, early, false), Some(12));
        // Gone after the launch window, when nothing is hidden, and for root.
        assert_eq!(
            hidden_owner_hint(12, HIDDEN_OWNER_HINT_DURATION, false),
            None
        );
        assert_eq!(hidden_owner_hint(0, early, false), None);
        assert_eq!(hidden_owner_hint(12, early, true), None);
    }

    #[test]
    fn parses_version_flag() {
        for flag in ["--version", "-V"] {
            let cfg = parse_args(vec!["sockettop".to_string(), flag.to_string()])
                .expect("version should parse successfully");
            assert!(cfg.version);
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        std::iter::once("sockettop")
            .chain(list.iter().copied())
            .map(String::from)
            .collect()
    }

    #[test]
    fn parses_filter_flags_ignoring_case() {
        let cfg = parse_args(args(&[
            "--proto", "TCP", "--state", "Listen", "--search", "nginx",
        ]))
        .expect("filters should parse");
        assert_eq!(cfg.view.proto_filter, ProtoFilter::Tcp);
        assert_eq!(cfg.view.state_filter, SocketFilter::Listen);
        assert_eq!(cfg.view.search_query, "nginx");

        let cfg = parse_args(args(&["--proto", "udp", "--state", "unconn"])).unwrap();
        assert_eq!(cfg.view.state_filter, SocketFilter::Unconn);
        let cfg = parse_args(args(&["--state", "time-wait"])).unwrap();
        assert_eq!(cfg.view.state_filter, SocketFilter::TimeWait);
    }

    #[test]
    fn parses_group_flag_and_refuses_it_with_json() {
        let cfg = parse_args(args(&["--once", "--group"])).unwrap();
        assert!(cfg.view.grouped);
        let err = parse_args(args(&["--json", "--group"])).unwrap_err();
        assert!(
            err.contains("--group cannot be combined with --json"),
            "{err}"
        );
    }

    #[test]
    fn owner_filter_keeps_one_processs_sockets() {
        let sockets = vec![
            sample_socket(80, TcpState::Listen, 1),
            sample_socket(443, TcpState::Listen, 2),
            sample_socket(8080, TcpState::Listen, 3),
        ];
        let mut map: InodeMap = HashMap::new();
        let nginx = ProcessInfo {
            pid: 10,
            name: "nginx".to_string(),
            cmdline: None,
        };
        map.insert(1, vec![nginx.clone()]);
        map.insert(2, vec![nginx]);

        let view = ViewOptions {
            owner_filter: Some(Some(10)),
            ..ViewOptions::default()
        };
        let ports: Vec<u16> = filtered_snapshot(&sockets, &map, &view)
            .iter()
            .map(|s| s.local_addr.port())
            .collect();
        assert_eq!(ports, [80, 443]);

        // `None` picks the sockets without a readable owner.
        let view = ViewOptions {
            owner_filter: Some(None),
            ..ViewOptions::default()
        };
        assert_eq!(filtered_snapshot(&sockets, &map, &view).len(), 1);
    }

    #[test]
    fn switching_views_keeps_the_cursor_on_the_same_process() {
        let sockets = vec![
            sample_socket(80, TcpState::Listen, 1),
            sample_socket(443, TcpState::Listen, 2),
            sample_socket(22, TcpState::Listen, 3),
        ];
        let mut map: InodeMap = HashMap::new();
        let proc_ = |pid, name: &str| ProcessInfo {
            pid,
            name: name.to_string(),
            cmdline: None,
        };
        map.insert(1, vec![proc_(10, "nginx")]);
        map.insert(2, vec![proc_(10, "nginx")]);
        map.insert(3, vec![proc_(20, "sshd")]);

        let mut view = ViewOptions {
            grouped: true,
            ..ViewOptions::default()
        };
        let (mut visible, mut groups, mut state) = (Vec::new(), Vec::new(), TableState::default());
        rebuild_view(&sockets, &map, &view, &mut visible, &mut groups, &mut state);
        // nginx has two sockets, so it comes first.
        assert_eq!(
            groups.iter().map(|g| g.key()).collect::<Vec<_>>(),
            [Some(10), Some(20)]
        );

        // The cursor follows sshd when its socket count changes the order.
        state.select(Some(1));
        let more_sshd = [
            sockets.clone(),
            vec![
                sample_socket(2222, TcpState::Listen, 4),
                sample_socket(2223, TcpState::Listen, 5),
            ],
        ]
        .concat();
        map.insert(4, vec![proc_(20, "sshd")]);
        map.insert(5, vec![proc_(20, "sshd")]);
        rebuild_view(
            &more_sshd,
            &map,
            &view,
            &mut visible,
            &mut groups,
            &mut state,
        );
        assert_eq!(groups[0].key(), Some(20));
        assert_eq!(state.selected(), Some(0));

        // `Enter` on nginx lists only its sockets, cursor on the first.
        view.grouped = false;
        view.owner_filter = Some(Some(10));
        state.select(None);
        rebuild_view(
            &more_sshd,
            &map,
            &view,
            &mut visible,
            &mut groups,
            &mut state,
        );
        apply_reselect(Reselect::First, &mut state, &visible, &groups, &map);
        assert_eq!(visible.len(), 2);
        assert_eq!(state.selected(), Some(0));
        assert!(groups.is_empty());

        // `P` back from all sockets lands on sshd's first socket.
        view.owner_filter = None;
        state.select(None);
        rebuild_view(
            &more_sshd,
            &map,
            &view,
            &mut visible,
            &mut groups,
            &mut state,
        );
        apply_reselect(
            Reselect::FirstOwnedBy(Some(20)),
            &mut state,
            &visible,
            &groups,
            &map,
        );
        assert_eq!(visible[state.selected().unwrap()].local_addr.port(), 22);
    }

    #[test]
    fn rejects_bad_or_impossible_filters() {
        let err = parse_args(args(&["--proto", "sctp"])).unwrap_err();
        assert!(
            err.contains("expected all, tcp, udp, raw, or unix"),
            "{err}"
        );
        let err = parse_args(args(&["--state", "open"])).unwrap_err();
        assert!(err.contains("invalid --state value 'open'"), "{err}");
        assert!(
            parse_args(args(&["--search"]))
                .unwrap_err()
                .contains("requires a value")
        );

        // These can never match anything, so they are refused with an explanation.
        let err = parse_args(args(&["--proto", "udp", "--state", "listen"])).unwrap_err();
        assert_eq!(err, "--state listen never matches --proto udp sockets");
        assert!(parse_args(args(&["--proto", "tcp", "--state", "unconn"])).is_err());
    }

    #[test]
    fn one_shot_output_honours_filters() {
        let sockets = vec![
            sample_socket(80, TcpState::Listen, 1),
            sample_socket(8080, TcpState::Established, 2),
        ];
        let map = HashMap::new();
        let view = ViewOptions {
            state_filter: SocketFilter::Listen,
            ..ViewOptions::default()
        };
        let visible = filtered_snapshot(&sockets, &map, &view);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].local_addr.port(), 80);
    }

    #[test]
    fn parses_json_flag() {
        let cfg = parse_args(vec!["sockettop".to_string(), "--json".to_string()])
            .expect("--json should parse");
        assert!(cfg.json);
        assert!(!cfg.once);
        assert!(USAGE.contains("--json"));
    }

    #[test]
    fn help_flag_is_success_not_error() {
        // `--help` must not go through the error path (stderr, exit code 2).
        for flag in ["--help", "-h"] {
            let args = vec!["sockettop".to_string(), flag.to_string()];
            let cfg = parse_args(args).expect("help should parse successfully");
            assert!(cfg.help);
        }

        // Unknown arguments are still errors and include the usage text.
        let err = parse_args(vec!["sockettop".to_string(), "--bogus".to_string()])
            .expect_err("unknown flag should fail");
        assert!(err.contains("--bogus"));
        assert!(err.contains("usage: sockettop"));
    }

    #[test]
    fn refresh_keeps_cursor_on_same_socket_when_rows_move() {
        let view = ViewOptions::default();
        let map = HashMap::new();
        let before = vec![
            sample_socket(1000, TcpState::Listen, 1),
            sample_socket(2000, TcpState::Listen, 2),
            sample_socket(3000, TcpState::Listen, 3),
        ];
        let mut state = TableState::default();
        let visible = refresh_visible_sockets(&before, &map, &view, &[], &mut state);
        // Select the socket on port 3000 (row 2).
        state.select(Some(2));

        // Port 1000 closes and two new sockets appear at the top, moving port 3000 to row 3.
        // The old behaviour kept row 2, which would now point at port 2000.
        let after = vec![
            sample_socket(4000, TcpState::Listen, 4),
            sample_socket(5000, TcpState::Listen, 5),
            sample_socket(2000, TcpState::Listen, 2),
            sample_socket(3000, TcpState::Listen, 3),
        ];
        let visible = refresh_visible_sockets(&after, &map, &view, &visible, &mut state);
        let selected = state.selected().and_then(|idx| visible.get(idx));
        assert_eq!(selected.map(|s| s.local_addr.port()), Some(3000));
    }

    #[test]
    fn refresh_tells_apart_sockets_that_share_inode_zero() {
        // Kernel-held TIME-WAIT sockets all report inode 0; the cursor must not jump between them.
        let view = ViewOptions::default();
        let map = HashMap::new();
        let before = vec![
            sample_socket(1000, TcpState::TimeWait, 0),
            sample_socket(2000, TcpState::TimeWait, 0),
        ];
        let mut state = TableState::default();
        let visible = refresh_visible_sockets(&before, &map, &view, &[], &mut state);
        state.select(Some(1));

        let after = vec![
            sample_socket(2000, TcpState::TimeWait, 0),
            sample_socket(1000, TcpState::TimeWait, 0),
        ];
        let visible = refresh_visible_sockets(&after, &map, &view, &visible, &mut state);
        let selected = state.selected().and_then(|idx| visible.get(idx));
        assert_eq!(selected.map(|s| s.local_addr.port()), Some(2000));
    }

    #[test]
    fn refresh_clamps_cursor_when_selected_socket_disappears() {
        let view = ViewOptions::default();
        let map = HashMap::new();
        let before = vec![
            sample_socket(1000, TcpState::Listen, 1),
            sample_socket(2000, TcpState::Listen, 2),
            sample_socket(3000, TcpState::Listen, 3),
        ];
        let mut state = TableState::default();
        let visible = refresh_visible_sockets(&before, &map, &view, &[], &mut state);
        state.select(Some(2));

        // The selected socket closes: fall back to clamping the old row index.
        let after = vec![sample_socket(1000, TcpState::Listen, 1)];
        refresh_visible_sockets(&after, &map, &view, &visible, &mut state);
        assert_eq!(state.selected(), Some(0));
    }

    #[test]
    fn rejects_invalid_interval() {
        // Zero poll timeout is rejected so the event loop cannot busy-spin.
        let args = vec![
            "sockettop".to_string(),
            "--interval-ms".to_string(),
            "0".to_string(),
        ];
        assert!(parse_args(args).is_err());
    }

    #[test]
    fn once_output_keeps_columns_aligned_with_long_ipv6() {
        let mut v6 = sample_socket(443, TcpState::Established, 1);
        v6.proto = "tcp6";
        v6.remote_addr = "[2a00:1450:4009:81f::200e]:443".parse().unwrap();
        let v4 = sample_socket(8080, TcpState::Listen, 2);

        let table = format_socket_table(&[v6, v4], &HashMap::new(), None);
        let lines: Vec<&str> = table.lines().collect();

        // The PID column starts at the same position in the header and in both rows.
        let pid_col = lines[0].find("PID").unwrap();
        assert_eq!(&lines[2][pid_col..pid_col + 1], "-");
        assert_eq!(&lines[3][pid_col..pid_col + 1], "-");
        assert!(lines[2].contains("[2a00:1450:4009:81f::200e]:443"));
        // The rule under the header reaches the end of the `PROCESS` heading.
        assert_eq!(lines[1].len(), lines[0].len());
    }

    #[test]
    fn formats_rows_with_and_without_pid() {
        let sockets = vec![sample_socket(8080, TcpState::Listen, 555)];
        let mut map = HashMap::new();
        map.insert(
            555,
            vec![ProcessInfo {
                pid: 1200,
                name: "python3".to_string(),
                cmdline: None,
            }],
        );

        let table = format_socket_table(&sockets, &map, None);
        assert!(table.contains("LISTEN"));
        assert!(table.contains("127.0.0.1:8080"));
        assert!(table.contains("1200"));
        assert!(table.contains("python3"));
    }

    #[test]
    fn cycles_and_applies_socket_filters() {
        let mut udp_est = sample_socket(5353, TcpState::Established, 5);
        udp_est.proto = "udp";

        let sockets = vec![
            sample_socket(80, TcpState::Listen, 1),
            sample_socket(51234, TcpState::Established, 2),
            sample_socket(51235, TcpState::TimeWait, 3),
            sample_socket(51236, TcpState::CloseWait, 4),
            udp_est,
        ];
        let proc_map = HashMap::new();

        // `All` filter and protocol keeps all five entries.
        assert_eq!(
            apply_filters(&sockets, &proc_map, SocketFilter::All, ProtoFilter::All, "").len(),
            5
        );

        // `Established` across all protocols matches both TCP (inode 2) and UDP (inode 5).
        let est = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::Established,
            ProtoFilter::All,
            "",
        );
        assert_eq!(est.len(), 2);

        // Combining `Established` with `ProtoFilter::Udp` narrows to only the UDP socket.
        let udp_est_only = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::Established,
            ProtoFilter::Udp,
            "",
        );
        assert_eq!(udp_est_only.len(), 1);
        assert_eq!(udp_est_only[0].local_addr.port(), 5353);

        let listen = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::Listen,
            ProtoFilter::All,
            "",
        );
        assert_eq!(listen.len(), 1);
        assert_eq!(listen[0].local_addr.port(), 80);

        let close_wait = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::CloseWait,
            ProtoFilter::All,
            "",
        );
        assert_eq!(close_wait.len(), 1);
        assert_eq!(close_wait[0].local_addr.port(), 51236);

        let tw = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::TimeWait,
            ProtoFilter::All,
            "",
        );
        assert_eq!(tw.len(), 1);
        assert_eq!(tw[0].local_addr.port(), 51235);

        // Five steps from `All` in `All`/`Tcp` mode completes a full filter cycle back to `All`.
        assert_eq!(
            SocketFilter::All
                .next_for_proto(ProtoFilter::All)
                .next_for_proto(ProtoFilter::All)
                .next_for_proto(ProtoFilter::All)
                .next_for_proto(ProtoFilter::All)
                .next_for_proto(ProtoFilter::All),
            SocketFilter::All
        );
    }

    #[test]
    fn cycles_state_filters_according_to_protocol() {
        // In UDP mode, `f` toggles cleanly between `All` and `Unconn`.
        assert_eq!(
            SocketFilter::All.next_for_proto(ProtoFilter::Udp),
            SocketFilter::Unconn
        );
        assert_eq!(
            SocketFilter::Unconn.next_for_proto(ProtoFilter::Udp),
            SocketFilter::All
        );
        // Arriving from a TCP-specific state jumps straight to `Unconn`.
        assert_eq!(
            SocketFilter::TimeWait.next_for_proto(ProtoFilter::Udp),
            SocketFilter::Unconn
        );

        // In TCP/All mode, cycling visits TCP states and loops back to `All`.
        assert_eq!(
            SocketFilter::All.next_for_proto(ProtoFilter::Tcp),
            SocketFilter::Established
        );
        assert_eq!(
            SocketFilter::TimeWait.next_for_proto(ProtoFilter::Tcp),
            SocketFilter::All
        );
    }

    #[test]
    fn sanitizes_tcp_only_state_filters_when_entering_udp() {
        // TCP-only states reset to `All` when switching into `ProtoFilter::Udp`.
        assert_eq!(
            SocketFilter::Listen.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::All
        );
        assert_eq!(
            SocketFilter::CloseWait.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::All
        );
        assert_eq!(
            SocketFilter::TimeWait.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::All
        );

        // States valid for UDP remain intact.
        assert_eq!(
            SocketFilter::All.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::All
        );
        assert_eq!(
            SocketFilter::Unconn.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::Unconn
        );
        assert_eq!(
            SocketFilter::Established.sanitize_for_proto(ProtoFilter::Udp),
            SocketFilter::Established
        );
    }

    #[test]
    fn matches_unconn_only_for_unconnected_udp_and_udp6_sockets() {
        let mut udp_unconn = sample_socket(5353, TcpState::Close, 21);
        udp_unconn.proto = "udp";

        let mut udp6_unconn = sample_socket(546, TcpState::Close, 22);
        udp6_unconn.proto = "udp6";

        let mut udp_established = sample_socket(9000, TcpState::Established, 23);
        udp_established.proto = "udp";

        // Raw `TcpState::Close` on a `tcp` socket must not match `SocketFilter::Unconn`.
        let tcp_closed = sample_socket(8080, TcpState::Close, 24);

        let sockets = vec![udp_unconn, udp6_unconn, udp_established, tcp_closed];
        let proc_map = HashMap::new();
        let filtered = apply_filters(
            &sockets,
            &proc_map,
            SocketFilter::Unconn,
            ProtoFilter::Udp,
            "",
        );

        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].inode, 21);
        assert_eq!(filtered[1].inode, 22);
    }

    #[test]
    fn clamps_selection_when_filter_shrinks_rows() {
        let mut state = TableState::default();
        state.select(Some(4));
        // Clamp out-of-range index `4` down to the last valid index `1` for length `2`.
        clamp_selection(&mut state, 2);
        assert_eq!(state.selected(), Some(1));

        // Clear selection when no rows remain visible.
        clamp_selection(&mut state, 0);
        assert_eq!(state.selected(), None);
    }

    #[test]
    fn sorts_sockets_by_port_and_pid() {
        let mut sockets = vec![
            SocketEntry {
                proto: "tcp",
                local_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8080)),
                remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443)),
                state: TcpState::Established,
                uid: Some(1000),
                inode: 20,
                tx_queue: 0,
                rx_queue: 0,
                unix: None,
                traffic: None,
                remote_host: None,
            },
            SocketEntry {
                proto: "tcp",
                local_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 53)),
                remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80)),
                state: TcpState::Listen,
                uid: Some(1000),
                inode: 10,
                tx_queue: 0,
                rx_queue: 0,
                unix: None,
                traffic: None,
                remote_host: None,
            },
        ];

        // Only inode `20` has a mapped PID; inode `10` maps to `u32::MAX` and sorts after it.
        let mut proc_map = HashMap::new();
        proc_map.insert(
            20,
            vec![ProcessInfo {
                pid: 100,
                name: "app".to_string(),
                cmdline: None,
            }],
        );

        sort_sockets(&mut sockets, &proc_map, SortMode::LocalPort);
        assert_eq!(sockets[0].local_addr.port(), 53);
        assert_eq!(sockets[1].local_addr.port(), 8080);

        sort_sockets(&mut sockets, &proc_map, SortMode::RemotePort);
        assert_eq!(sockets[0].remote_addr.port(), 80);
        assert_eq!(sockets[1].remote_addr.port(), 443);

        sort_sockets(&mut sockets, &proc_map, SortMode::Pid);
        assert_eq!(sockets[0].inode, 20);
        assert_eq!(sockets[1].inode, 10);
    }

    #[test]
    fn filters_sockets_by_protocol() {
        let mut tcp6_sock = sample_socket(443, TcpState::Established, 10);
        tcp6_sock.proto = "tcp6";

        let mut udp_sock = sample_socket(5353, TcpState::Close, 11);
        udp_sock.proto = "udp";

        let mut udp6_sock = sample_socket(546, TcpState::Close, 12);
        udp6_sock.proto = "udp6";

        let sockets = vec![
            sample_socket(80, TcpState::Listen, 9),
            tcp6_sock,
            udp_sock,
            udp6_sock,
        ];
        let proc_map = HashMap::new();
        let tcp_only = apply_filters(&sockets, &proc_map, SocketFilter::All, ProtoFilter::Tcp, "");
        assert_eq!(tcp_only.len(), 2);
        assert!(tcp_only.iter().all(|s| matches!(s.proto, "tcp" | "tcp6")));

        let udp_only = apply_filters(&sockets, &proc_map, SocketFilter::All, ProtoFilter::Udp, "");
        assert_eq!(udp_only.len(), 2);
        assert!(udp_only.iter().all(|s| matches!(s.proto, "udp" | "udp6")));
    }

    #[test]
    fn matches_search_by_process_exact_port_and_case() {
        let sock_80 = sample_socket(80, TcpState::Listen, 100);
        let sock_8080 = sample_socket(8080, TcpState::Established, 200);

        let mut proc_map = HashMap::new();
        proc_map.insert(
            200,
            vec![ProcessInfo {
                pid: 4242,
                name: "NginxWorker".to_string(),
                cmdline: None,
            }],
        );

        assert!(matches_search(&sock_80, &proc_map, ""));
        assert!(matches_search(&sock_80, &proc_map, "80"));
        assert!(!matches_search(&sock_8080, &proc_map, "80"));
        assert!(matches_search(&sock_8080, &proc_map, "8080"));
        assert!(matches_search(&sock_8080, &proc_map, "nginx"));
        assert!(matches_search(&sock_8080, &proc_map, "4242"));
    }

    #[test]
    fn matches_search_finds_ipv4_mapped_ipv6_by_ipv4_address() {
        let mut mapped_sock = sample_socket(8443, TcpState::Established, 300);
        mapped_sock.proto = "tcp6";
        mapped_sock.local_addr = "[::ffff:192.168.1.42]:8443".parse().unwrap();
        mapped_sock.remote_addr = "[::ffff:10.0.0.15]:51514".parse().unwrap();

        let proc_map = HashMap::new();

        // Matches normalized IPv4 addresses or prefixes on both local and remote sides.
        assert!(matches_search(&mapped_sock, &proc_map, "192.168.1.42"));
        assert!(matches_search(&mapped_sock, &proc_map, "192.168.1."));
        assert!(matches_search(&mapped_sock, &proc_map, "10.0.0.15"));
        assert!(matches_search(&mapped_sock, &proc_map, "tcp6"));

        // Does not falsely match a different IPv4 address or a port substring like "844".
        assert!(!matches_search(&mapped_sock, &proc_map, "192.168.1.99"));
        assert!(!matches_search(&mapped_sock, &proc_map, "844"));
    }

    #[test]
    fn copy_target_picks_the_useful_value() {
        let mut connected = sample_socket(51514, TcpState::Established, 7);
        connected.remote_addr = "[::ffff:140.82.113.26]:443".parse().unwrap();
        let listener = sample_socket(8080, TcpState::Listen, 8);
        let hidden = sample_socket(9090, TcpState::Established, 9);
        let mut proc_map = InodeMap::new();
        for inode in [7, 8] {
            proc_map.insert(
                inode,
                vec![ProcessInfo {
                    pid: 4321,
                    name: "nginx".to_string(),
                    cmdline: Some("nginx: master process".to_string()),
                }],
            );
        }
        let copy = |alternate, socket: &SocketEntry| {
            copy_target(alternate, Some(socket), None, &proc_map).map(|(text, _)| text)
        };

        // `y`: the remote end, unwrapped from IPv4-mapped form; the local address when there is none.
        assert_eq!(copy(false, &connected), Ok("140.82.113.26:443".to_string()));
        assert_eq!(copy(false, &listener), Ok("127.0.0.1:8080".to_string()));
        // `Y`: the owner's PID, or an explanation when it's unknown.
        assert_eq!(copy(true, &connected), Ok("4321".to_string()));
        assert!(copy(true, &hidden).is_err());
        assert_eq!(
            copy_target(false, None, None, &proc_map),
            Err("nothing selected")
        );

        // Process view: `y` the PID, `Y` the full command line.
        let groups = group_by_process(
            &[connected.clone(), listener.clone(), hidden.clone()],
            &proc_map,
        );
        let nginx = groups.iter().find(|g| g.pid == Some(4321)).unwrap();
        let no_owner = groups.iter().find(|g| g.pid.is_none()).unwrap();
        assert_eq!(
            copy_target(false, None, Some(nginx), &proc_map),
            Ok(("4321".to_string(), "copied PID 4321".to_string()))
        );
        assert_eq!(
            copy_target(true, None, Some(nginx), &proc_map).map(|(text, _)| text),
            Ok("nginx: master process".to_string())
        );
        assert!(copy_target(false, None, Some(no_owner), &proc_map).is_err());
    }

    #[test]
    fn completions_and_man_page_cover_every_flag() {
        let flags: Vec<&str> = USAGE
            .split(|c: char| c.is_whitespace() || "[]|(),;".contains(c))
            .filter(|word| word.starts_with("--"))
            .collect();
        assert!(flags.contains(&"--interval-ms"), "{flags:?}");
        // The man page escapes `-` as `\-`.
        let man = include_str!("../docs/sockettop.1").replace("\\-", "-");
        for (file, text) in [
            (
                "sockettop.bash",
                include_str!("../completions/sockettop.bash"),
            ),
            ("_sockettop", include_str!("../completions/_sockettop")),
            ("sockettop.1", man.as_str()),
        ] {
            for flag in &flags {
                assert!(text.contains(flag), "{file} is missing {flag}");
            }
        }
        // fish names long options without the dashes: `-l interval-ms`.
        let fish = include_str!("../completions/sockettop.fish");
        for flag in &flags {
            assert!(
                fish.contains(&format!("-l {}", &flag[2..])),
                "sockettop.fish is missing {flag}"
            );
        }
    }

    /// A Unix socket fixture, parsed from a `/proc/net/unix` line.
    fn unix_socket(flags: &str, state: &str, inode: u64, path: &str) -> SocketEntry {
        net_sockets::parse_unix_line(&format!(
            "0000000000000000: 00000002 00000000 {flags} 0001 {state} {inode} {path}"
        ))
        .unwrap()
    }

    #[test]
    fn unix_sockets_have_their_own_protocol_mode() {
        let tcp = sample_socket(443, TcpState::Established, 1);
        let listener = unix_socket("00010000", "01", 2, "/run/user/1000/bus");
        let connected = unix_socket("00000000", "03", 3, "");
        let sockets = [tcp, listener, connected];
        let map = InodeMap::new();
        let shown = |proto, state| {
            apply_filters(&sockets, &map, state, proto, "")
                .iter()
                .map(|s| s.inode)
                .collect::<Vec<_>>()
        };

        // ALL keeps to TCP and UDP; UNIX shows only Unix sockets.
        assert_eq!(shown(ProtoFilter::All, SocketFilter::All), [1]);
        assert_eq!(shown(ProtoFilter::Unix, SocketFilter::All), [2, 3]);
        assert_eq!(shown(ProtoFilter::Unix, SocketFilter::Listen), [2]);
        assert_eq!(shown(ProtoFilter::Unix, SocketFilter::Established), [3]);
        assert_eq!(ProtoFilter::Udp.next(), ProtoFilter::Raw);
        assert_eq!(ProtoFilter::Raw.next(), ProtoFilter::Unix);
        assert_eq!(ProtoFilter::Unix.next(), ProtoFilter::All);

        // `f` cycles the states Unix sockets can be in, named as they are.
        let mut state = SocketFilter::All;
        let mut labels = Vec::new();
        for _ in 0..4 {
            state = state.next_for_proto(ProtoFilter::Unix);
            labels.push(state.label_for(ProtoFilter::Unix));
        }
        assert_eq!(labels, ["CONNECTED", "LISTEN", "UNCONN", "ALL"]);

        // Search matches the path.
        let found = apply_filters(
            &sockets,
            &map,
            SocketFilter::All,
            ProtoFilter::Unix,
            "user/1000",
        );
        assert_eq!(found.len(), 1);
        // `s` sorts by path, with unnamed sockets last; ports don't apply.
        assert_eq!(SortMode::None.next(true), SortMode::Path);
        assert_eq!(SortMode::LocalPort.sanitize(true), SortMode::None);
        let mut sorted = vec![sockets[2].clone(), sockets[1].clone()];
        sort_sockets(&mut sorted, &map, SortMode::Path);
        assert_eq!(sorted[0].inode, 2);
    }

    #[test]
    fn unix_cli_flags_and_copy() {
        let args = |list: &[&str]| {
            std::iter::once("sockettop".to_string())
                .chain(list.iter().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        };
        let cfg = parse_args(args(&["--proto", "unix", "--state", "connected"])).unwrap();
        assert_eq!(cfg.view.proto_filter, ProtoFilter::Unix);
        assert_eq!(cfg.view.state_filter, SocketFilter::Established);
        assert_eq!(
            parse_args(args(&["--proto", "unix", "--state", "time-wait"])).unwrap_err(),
            "--state time-wait never matches --proto unix sockets"
        );

        // `y` copies a Unix socket's path, and explains when it has none.
        let named = unix_socket("00010000", "01", 2, "/run/user/1000/bus");
        let unnamed = unix_socket("00000000", "03", 3, "");
        let map = InodeMap::new();
        assert_eq!(
            copy_target(false, Some(&named), None, &map).map(|(text, _)| text),
            Ok("/run/user/1000/bus".to_string())
        );
        assert!(copy_target(false, Some(&unnamed), None, &map).is_err());

        let table = format_unix_table(&[named, unnamed], &map);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines[0], "TYPE      STATE         PID      PROCESS PATH");
        assert_eq!(
            lines[2],
            "stream    LISTEN        -        -       /run/user/1000/bus"
        );
        assert_eq!(lines[3], "stream    CONNECTED     -        -       -");
    }

    #[test]
    fn raw_sockets_join_all_and_have_their_own_mode() {
        let data = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n   18: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 27708 2 0000000074f46192 0\n";
        let path = std::env::temp_dir().join(format!("sockettop-raw6-{}", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let raw = parse_proc_net_raw6(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].proto, "raw6");
        // The "port" of a raw socket is the IP protocol: 58 is ICMPv6.
        assert_eq!(raw[0].local_addr.port(), 58);
        assert_eq!(display_state_for_proto("raw6", raw[0].state), "UNCONN");

        let tcp = sample_socket(443, TcpState::Established, 1);
        let sockets = [tcp, raw[0].clone()];
        let map = InodeMap::new();
        let shown = |proto, state| apply_filters(&sockets, &map, state, proto, "").len();
        assert_eq!(shown(ProtoFilter::All, SocketFilter::All), 2);
        assert_eq!(shown(ProtoFilter::Raw, SocketFilter::All), 1);
        assert_eq!(shown(ProtoFilter::Raw, SocketFilter::Unconn), 1);
        assert_eq!(shown(ProtoFilter::Raw, SocketFilter::Listen), 0);
        assert!(
            parse_args(["sockettop", "--proto", "raw", "--state", "listen"].map(String::from))
                .is_err()
        );

        // Raw sockets count separately in the process view, not as UDP.
        let groups = group_by_process(&sockets, &map);
        assert_eq!((groups[0].tcp, groups[0].udp, groups[0].raw), (1, 0, 1));
    }

    #[test]
    fn delay_takes_seconds_like_top() {
        let parse = |a: &[&str]| {
            parse_args(
                std::iter::once("sockettop")
                    .chain(a.iter().copied())
                    .map(String::from),
            )
        };
        assert_eq!(parse(&["-d", "0.5"]).unwrap().interval_ms, 500);
        assert_eq!(parse(&["--delay", "2"]).unwrap().interval_ms, 2000);
        assert_eq!(parse(&["--interval-ms", "250"]).unwrap().interval_ms, 250);
        // The last one given wins, whichever form it has.
        assert_eq!(
            parse(&["-d", "3", "--interval-ms", "100"])
                .unwrap()
                .interval_ms,
            100
        );
        assert!(parse(&["-d", "0"]).unwrap_err().contains("at least"));
        assert!(parse(&["-d", "0.0001"]).is_err());
        assert!(parse(&["-d", "-1"]).is_err());
        assert!(
            parse(&["-d", "fast"])
                .unwrap_err()
                .contains("invalid --delay")
        );
        assert!(parse(&["-d", "inf"]).is_err());
        assert!(parse(&["-d", "NaN"]).is_err());
        assert!(parse(&["-d"]).unwrap_err().contains("requires a value"));
    }
}
