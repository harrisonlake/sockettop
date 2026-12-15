//! Terminal user interface rendering for `sockettop` using `ratatui`.
//!
//! Keeps drawing logic separate from `/proc` parsing and event handling so layout
//! changes stay isolated in one place.

use std::collections::{HashMap, HashSet, VecDeque};

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState};

use crate::diag::{Rate, Traffic};
use crate::groups::ProcessGroup;
use crate::net_sockets::{
    MIN_ADDR_WIDTH, SocketEntry, SocketKey, TcpState, UNIX_KIND_WIDTH, UnixInfo, display_ip,
    display_state_for_proto, format_socket_addr, socket_key,
};
use crate::proc_map::{InodeMap, owner_label, primary_owner};
use crate::services::{ServiceNames, format_addr, format_endpoint};
use crate::users::format_user;

/// Read-only view data passed into [`draw_ui`] on each frame.
pub struct UiSnapshot<'a> {
    /// Socket entries to display (already filtered if an active filter is set).
    pub sockets: &'a [SocketEntry],
    /// Lookup map from socket inode to every process holding it.
    pub proc_map: &'a InodeMap,
    /// UID-to-user-name map from `/etc/passwd`, used by the inspector.
    pub user_names: &'a HashMap<u32, String>,
    /// Refresh cadence in milliseconds, shown in the header bar.
    pub interval_ms: u64,
    /// When `true`, new `/proc` snapshots are paused while the UI remains interactive.
    pub paused: bool,
    /// Label describing the active TCP state filter (such as `"ALL"` or `"LISTEN"`).
    pub filter_label: &'a str,
    /// Label describing the active protocol filter (such as `"ALL"`, `"TCP"`, or `"UDP"`).
    pub proto_label: &'a str,
    /// Label describing the active sorting mode (such as `"DEFAULT"` or `"PID"`).
    pub sort_label: &'a str,
    /// Active live search query string (empty when no search filter is set).
    pub search_query: &'a str,
    /// `true` while the user is actively typing into the search prompt.
    pub searching: bool,
    /// When `true`, renders the side/bottom socket detail inspector pane (`[i]`).
    pub show_inspector: bool,
    /// Currently highlighted socket entry, if a table row is selected.
    pub selected_socket: Option<&'a SocketEntry>,
    /// Error from the most recent failed refresh; the table then shows the last good snapshot.
    pub refresh_error: Option<&'a str>,
    /// Width wanted for the LOCAL and REMOTE columns; [`socket_layout`] fits it to the terminal.
    pub addr_width: usize,
    /// Number of sockets whose owner is hidden, while the brief launch hint is showing; `None`
    /// once it has expired or when nothing is hidden.
    pub hidden_owner_hint: Option<usize>,
    /// `true` when running as root, so the inspector does not suggest `sudo`.
    pub as_root: bool,
    /// Connections opened in the last few seconds, marked with a dot and shown in bold.
    pub new_sockets: &'a HashSet<SocketKey>,
    /// Process groups when the `P` view is on (one row per process); `None` shows sockets.
    pub groups: Option<&'a [ProcessGroup]>,
    /// Currently highlighted process group in the `P` view.
    pub selected_group: Option<&'a ProcessGroup>,
    /// Header label for the process the socket list is narrowed to (after `Enter` on a group).
    pub owner_filter: Option<&'a str>,
    /// `true` with `NO_COLOR`, `--no-color` or after `c`: everything is drawn without colour.
    pub no_color: bool,
    /// Short-lived message after an action, such as what `y` copied; shown after LIVE.
    pub notice: Option<&'a str>,
    /// `true` when the protocol filter is UNIX: tables show Unix socket columns.
    pub unix_view: bool,
    /// Service names to show ports with (`:https`); `None` shows port numbers (`n`).
    pub services: Option<&'a ServiceNames>,
    /// `true` while the `?` key list is open over the table.
    pub show_help: bool,
    /// Shows the TRAFFIC column when it fits (`t` hides it).
    pub show_traffic: bool,
    /// Width the REMOTE column would like: `addr_width`, or more for host names (`r`).
    pub remote_width: usize,
    /// Path of the socket at the other end of the selected Unix socket, when it has one.
    pub peer_path: Option<&'a str>,
    /// Recent speeds of the selected connection or process, oldest first, one per refresh.
    pub history: Option<&'a VecDeque<Rate>>,
    /// How far back a full history reaches, for the graph's label.
    pub history_span: std::time::Duration,
}

/// Returns cell styling for a socket state, distinguishing UDP `UNCONN` from TCP states.
fn state_style(proto: &str, state: &TcpState) -> Style {
    // Muted cyan distinguishes connectionless UDP sockets from TCP connection states.
    if matches!(proto, "udp" | "udp6" | "raw" | "raw6" | "unix") && *state == TcpState::Close {
        return Style::default().fg(Color::Cyan);
    }

    match state {
        TcpState::Established => Style::default().fg(Color::Green),
        TcpState::Listen => Style::default().fg(Color::Yellow),
        TcpState::CloseWait | TcpState::LastAck | TcpState::Closing => {
            Style::default().fg(Color::Red)
        }
        TcpState::TimeWait | TcpState::FinWait1 | TcpState::FinWait2 => {
            Style::default().fg(Color::Magenta)
        }
        _ => Style::default().fg(Color::DarkGray),
    }
}

/// Where the socket table was drawn, for paging and mouse clicks.
#[derive(Debug, Clone, Copy, Default)]
pub struct TableLayout {
    /// Number of socket rows visible at once (one page for `PgUp`/`PgDn`), at least 1.
    pub page_rows: usize,
    /// Screen area of the table, including its border and column header.
    pub area: Rect,
}

/// Returns the index into the visible rows of the socket clicked at (`column`, `row`), or
/// `None` when the click was on the border, the column header, or empty space below the rows.
///
/// `offset` is the first row scrolled into view ([`TableState::offset`]) and `len` the number of
/// visible rows.
pub fn clicked_row(table: Rect, offset: usize, len: usize, column: u16, row: u16) -> Option<usize> {
    // Data rows start below the top border and column header, and stop above the bottom border.
    let first_row = table.y + 2;
    let inside_x = column > table.x && column < table.right().saturating_sub(1);
    let inside_y = row >= first_row && row < table.bottom().saturating_sub(1);
    if !(inside_x && inside_y) {
        return None;
    }
    let index = offset + usize::from(row - first_row);
    (index < len).then_some(index)
}

/// Renders the header summary, the socket or process table, optional inspector, and key hints.
///
/// Returns where the table was drawn, which the event loop uses for paging and mouse clicks.
pub fn draw_ui(
    frame: &mut Frame,
    snap: &UiSnapshot<'_>,
    table_state: &mut TableState,
) -> TableLayout {
    let hints = if snap.show_help {
        HELP_OPEN_HINTS
    } else if snap.searching {
        SEARCH_HINTS
    } else if snap.groups.is_some() {
        GROUP_HINTS
    } else {
        NORMAL_HINTS
    };

    // A 3-row header, a one-line footer of key hints, and the body between them.
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, outer[0], snap);

    let table_area = if snap.show_inspector {
        // Size the inspector to its content (plus borders), but never more than half the body.
        let lines = if snap.groups.is_some() {
            group_inspector_lines(snap)
        } else {
            inspector_lines(snap)
        };
        let max_height = outer[1].height / 2;
        let inspector_height = (lines.len() as u16 + 2).min(max_height);
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(inspector_height)])
            .split(outer[1]);

        render_inspector(frame, body[1], lines, snap.groups.is_some());
        body[0]
    } else {
        outer[1]
    };
    match snap.groups {
        Some(groups) => render_group_table(frame, table_area, snap, groups, table_state),
        None => render_socket_table(frame, table_area, snap, table_state),
    }

    render_footer(frame, outer[2], hints);
    if snap.show_help {
        render_help(frame, frame.area());
    }

    if snap.no_color {
        strip_colors(frame.buffer_mut());
    }

    TableLayout {
        // Two border rows and the column header row are not socket rows.
        page_rows: usize::from(table_area.height.saturating_sub(3)).max(1),
        area: table_area,
    }
}

/// Maximum number of additional owners listed in the inspector before collapsing to a count.
const MAX_LISTED_OWNERS: usize = 4;

/// Formats a byte count from the kernel socket queues.
/// `text` cut to `width` characters by dropping its start, marked with `…`: for host names,
/// whose end (domain and port) says the most.
fn keep_end(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len <= width || width == 0 {
        return text.to_string();
    }
    let tail: String = text.chars().skip(len - (width - 1)).collect();
    format!("…{tail}")
}

/// Width of the TRAFFIC column: `↓1.2M ↑ 40K`.
const TRAFFIC_WIDTH: u16 = 11;

/// A speed in 4 characters at most: `512B`, `9.5K`, `40K`, `1.2M`.
fn compact_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec < 999.5 {
        return format!("{bytes_per_sec:.0}B");
    }
    let mut value = bytes_per_sec;
    let mut unit = "B";
    for next in ["K", "M", "G", "T"] {
        if value < 999.5 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if value < 9.95 {
        format!("{value:.1}{unit}")
    } else {
        format!("{value:.0}{unit}")
    }
}

/// The TRAFFIC cell: download and upload speed, or nothing for an idle connection (and for one
/// seen only once, whose speed is not known yet), so busy rows stand out.
fn traffic_cell_text(rate: Option<Rate>) -> String {
    match rate {
        Some(rate) if rate.down >= 1.0 || rate.up >= 1.0 => format!(
            "↓{:>4} ↑{:>4}",
            compact_rate(rate.down),
            compact_rate(rate.up)
        ),
        _ => String::new(),
    }
}

/// A byte count for the inspector: `512 B`, `40.1 KiB`, `5.0 MiB`, `1.2 GiB`.
fn format_total(bytes: f64) -> String {
    let mut value = bytes;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{value:.0} B")
    } else {
        format!("{value:.1} {unit}")
    }
}

/// One sample as a block character, scaled to `peak`: `▁` for nothing, up to `█` for the peak.
fn spark(value: f64, peak: f64) -> char {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if value < 1.0 || peak < 1.0 {
        return BARS[0];
    }
    let level = ((value / peak) * 7.0).ceil().clamp(1.0, 7.0) as usize;
    BARS[level]
}

/// The inspector's graph: two lines of recent download and upload speed, each scaled to its own
/// peak, newest on the right. Empty when nothing moved in that time.
fn history_lines<'a>(history: &VecDeque<Rate>, span: std::time::Duration) -> Vec<Line<'a>> {
    let peak = |pick: fn(&Rate) -> f64| history.iter().map(pick).fold(0.0, f64::max);
    let (peak_down, peak_up) = (peak(|r| r.down), peak(|r| r.up));
    if peak_down < 1.0 && peak_up < 1.0 {
        return Vec::new();
    }
    let label = Style::default().fg(Color::Yellow);
    let line = |title: &'static str, arrow: &'static str, pick: fn(&Rate) -> f64, peak: f64| {
        let bars: String = history.iter().map(|r| spark(pick(r), peak)).collect();
        Line::from(vec![
            Span::styled(title, label),
            Span::raw(format!("{arrow} ")),
            Span::styled(bars, Style::default().fg(Color::Cyan)),
            Span::raw(format!("  peak {}/s", format_total(peak))),
        ])
    };
    let secs = span.as_secs();
    let span_text = if secs >= 60 && secs.is_multiple_of(60) {
        format!("last {} min", secs / 60)
    } else {
        format!("last {secs} s")
    };
    vec![
        line("History: ", "↓", |r| r.down, peak_down),
        line("         ", "↑", |r| r.up, peak_up),
        Line::from(Span::styled(
            format!("         {span_text}, newest on the right"),
            Style::default().fg(Color::DarkGray),
        )),
    ]
}

/// A round-trip time: `12.5 ms`, or `0.04 ms` on loopback where it is tiny.
fn format_rtt(rtt_us: u32) -> String {
    let ms = f64::from(rtt_us) / 1000.0;
    if ms < 1.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{ms:.1} ms")
    }
}

/// The inspector's traffic line: speed, totals, round-trip time and retransmits.
fn traffic_detail(traffic: &Traffic) -> String {
    let speed = traffic.rate.map_or_else(
        || "measuring…".to_string(),
        |r| format!("↓ {}/s  ↑ {}/s", format_total(r.down), format_total(r.up)),
    );
    let stats = &traffic.stats;
    format!(
        "{speed}  |  total {} received, {} sent  |  RTT {}  |  retransmits {}",
        format_total(stats.bytes_received as f64),
        format_total(stats.bytes_sent as f64),
        format_rtt(stats.rtt_us),
        stats.retransmits
    )
}

fn format_bytes(bytes: u32) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KiB", f64::from(bytes) / 1024.0),
        _ => format!("{:.1} MiB", f64::from(bytes) / 1_048_576.0),
    }
}

/// Explains in the inspector why a socket has no owner.
fn missing_owner_text(inode: u64, as_root: bool) -> &'static str {
    if inode == 0 {
        // Kernel-held sockets such as TIME-WAIT belong to no process at all.
        "none (kernel-held socket, such as TIME-WAIT)"
    } else if as_root {
        // Root can read every process, so the owner most likely exited between the two reads.
        "unknown (the process exited or could not be read)"
    } else {
        "hidden: owned by another user (run with sudo to see it)"
    }
}

/// Formats the brief launch hint, such as `12 owners hidden - run with sudo to see them`.
fn hidden_owner_hint_text(count: usize) -> String {
    if count == 1 {
        "1 owner hidden - run with sudo to see it".to_string()
    } else {
        format!("{count} owners hidden - run with sudo to see them")
    }
}

/// Builds the inspector pane's lines for the selected socket.
fn inspector_lines<'a>(snap: &UiSnapshot<'a>) -> Vec<Line<'a>> {
    let Some(sock) = snap.selected_socket else {
        return vec![Line::from("No socket selected.")];
    };

    let mut lines = if let Some(unix) = &sock.unix {
        unix_inspector_lines(snap, sock, unix)
    } else {
        inet_inspector_lines(snap, sock)
    };
    push_owner_lines(snap, sock, &mut lines);
    lines
}

/// Path line text for a Unix socket: abstract names (`@…`) and unnamed sockets are explained.
fn unix_path_text(path: Option<&str>) -> String {
    match path {
        Some(path) if path.starts_with('@') => format!("{path}  (abstract: a name, not a file)"),
        Some(path) => path.to_string(),
        None => "none (unnamed, such as the client end of a connection)".to_string(),
    }
}

/// The inspector's first lines for a Unix domain socket.
fn unix_inspector_lines<'a>(
    snap: &UiSnapshot<'a>,
    sock: &SocketEntry,
    unix: &UnixInfo,
) -> Vec<Line<'a>> {
    let label = |text: &'a str| Span::styled(text, Style::default().fg(Color::Yellow));
    vec![
        Line::from(vec![
            label("Type / State: "),
            Span::raw(format!(
                "unix {}  |  {}",
                unix.kind.as_str(),
                display_state_for_proto(sock.proto, sock.state)
            )),
            label("    User: "),
            Span::raw(
                sock.uid
                    .map_or_else(|| "-".to_string(), |uid| format_user(snap.user_names, uid)),
            ),
            label("    Inode: "),
            Span::raw(sock.inode.to_string()),
        ]),
        Line::from(vec![
            label("Path:    "),
            Span::raw(unix_path_text(unix.path.as_deref())),
        ]),
    ]
    .into_iter()
    .chain(unix.peer.map(|peer| {
        // Who is on the other end: its process (often hidden when it is another user's), and
        // its path when the other end is the named, listening side.
        let owner = match primary_owner(snap.proc_map, peer) {
            Some(owner) => format!("{} (PID {})", owner.name, owner.pid),
            None if snap.as_root => "no process".to_string(),
            None => "hidden (another user's; run with sudo to see it)".to_string(),
        };
        let path = snap
            .peer_path
            .map_or(String::new(), |path| format!("  |  {path}"));
        Line::from(vec![
            label("Peer:    "),
            Span::raw(format!("{owner}{path}  |  inode {peer}")),
        ])
    }))
    .collect()
}

/// The inspector's first lines for a TCP or UDP socket.
fn inet_inspector_lines<'a>(snap: &UiSnapshot<'a>, sock: &SocketEntry) -> Vec<Line<'a>> {
    let label = |text: &'a str| Span::styled(text, Style::default().fg(Color::Yellow));

    // Show the normalized display address with the port's service name, and the exact kernel
    // form only when it differs (for example IPv4-mapped IPv6 such as `[::ffff:10.0.0.1]:443`).
    let endpoint = |addr: std::net::SocketAddr| {
        let mut text = format_socket_addr(addr);
        if let Some(name) = snap.services.and_then(|n| n.name(sock.proto, addr.port())) {
            text.push_str(&format!(" ({name})"));
        }
        let exact = addr.to_string();
        if format_socket_addr(addr) != exact {
            text.push_str(&format!("  (exact: {exact})"));
        }
        text
    };

    vec![
        Line::from(vec![
            label("Proto / State: "),
            Span::raw(format!(
                "{}  |  {}",
                sock.proto,
                display_state_for_proto(sock.proto, sock.state)
            )),
            label("    User: "),
            Span::raw(
                sock.uid
                    .map_or_else(|| "-".to_string(), |uid| format_user(snap.user_names, uid)),
            ),
            label("    Inode: "),
            Span::raw(sock.inode.to_string()),
        ]),
        Line::from(vec![
            label("Local:   "),
            Span::raw(endpoint(sock.local_addr)),
        ]),
        Line::from(vec![
            label("Remote:  "),
            Span::raw(endpoint(sock.remote_addr)),
            Span::styled(
                sock.remote_host
                    .as_deref()
                    .map_or(String::new(), |host| format!("  {host}")),
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(vec![
            label("Queues:  "),
            Span::raw(format!(
                "send {}  |  receive {}",
                format_bytes(sock.tx_queue),
                format_bytes(sock.rx_queue)
            )),
        ]),
    ]
    .into_iter()
    // A listening socket never carries traffic itself: its connections do.
    .chain(
        sock.traffic
            .filter(|_| sock.state != TcpState::Listen)
            .map(|traffic| {
                Line::from(vec![
                    label("Traffic: "),
                    Span::raw(traffic_detail(&traffic)),
                ])
            }),
    )
    .chain(
        snap.history
            .filter(|_| sock.state != TcpState::Listen)
            .map(|h| history_lines(h, snap.history_span))
            .unwrap_or_default(),
    )
    .collect()
}

/// Appends the owning process, its command, and any other processes sharing the socket.
fn push_owner_lines<'a>(snap: &UiSnapshot<'a>, sock: &SocketEntry, lines: &mut Vec<Line<'a>>) {
    let label = |text: &'a str| Span::styled(text, Style::default().fg(Color::Yellow));
    let owners = snap
        .proc_map
        .get(&sock.inode)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let Some((first, others)) = owners.split_first() else {
        lines.push(Line::from(vec![
            label("Process: "),
            Span::raw(missing_owner_text(sock.inode, snap.as_root)),
        ]));
        return;
    };

    lines.push(Line::from(vec![
        label("Process: "),
        Span::raw(format!("{} (PID {})", first.name, first.pid)),
    ]));
    lines.push(Line::from(vec![
        label("Command: "),
        Span::raw(first.cmdline.clone().unwrap_or_else(|| "-".to_string())),
    ]));

    if !others.is_empty() {
        let noun = if others.len() == 1 {
            "process"
        } else {
            "processes"
        };
        lines.push(Line::from(vec![
            label("Shared:  "),
            Span::raw(format!("with {} other {noun}", others.len())),
        ]));
        for owner in others.iter().take(MAX_LISTED_OWNERS) {
            let cmd = owner.cmdline.as_deref().unwrap_or("-");
            lines.push(Line::from(format!(
                "         {} (PID {})  {cmd}",
                owner.name, owner.pid
            )));
        }
        if others.len() > MAX_LISTED_OWNERS {
            lines.push(Line::from(format!(
                "         … and {} more",
                others.len() - MAX_LISTED_OWNERS
            )));
        }
    }
}

/// Most listening addresses and remote hosts the process inspector lists before a count.
const MAX_LISTED_ADDRESSES: usize = 6;

/// Joins up to [`MAX_LISTED_ADDRESSES`] items, ending with `… and N more` when there are more.
fn join_limited(items: Vec<String>) -> String {
    let extra = items.len().saturating_sub(MAX_LISTED_ADDRESSES);
    let mut text = items
        .into_iter()
        .take(MAX_LISTED_ADDRESSES)
        .collect::<Vec<_>>()
        .join(", ");
    if extra > 0 {
        text.push_str(&format!(", … and {extra} more"));
    }
    text
}

/// Explains the no-owner group in the process inspector.
fn no_owner_group_text(as_root: bool) -> &'static str {
    if as_root {
        "none (kernel-held sockets such as TIME-WAIT, or processes that exited)"
    } else {
        "none (other users' processes, run with sudo to see them, or kernel-held sockets)"
    }
}

/// Builds the inspector pane's lines for the selected process in the `P` view.
fn group_inspector_lines<'a>(snap: &UiSnapshot<'a>) -> Vec<Line<'a>> {
    let label = |text: &'a str| Span::styled(text, Style::default().fg(Color::Yellow));

    let Some(group) = snap.selected_group else {
        return vec![Line::from("No process selected.")];
    };

    let process = match group.pid {
        Some(pid) => format!("{} (PID {pid})", group.name),
        None => no_owner_group_text(snap.as_root).to_string(),
    };
    let mut first = vec![label("Process: "), Span::raw(process)];
    if let Some(uid) = group.uid.filter(|_| group.pid.is_some()) {
        first.push(label("    User: "));
        first.push(Span::raw(format_user(snap.user_names, uid)));
    }
    let mut lines = vec![Line::from(first)];

    if group.pid.is_some() {
        lines.push(Line::from(vec![
            label("Command: "),
            Span::raw(group.cmdline.clone().unwrap_or_else(|| "-".to_string())),
        ]));
    }
    let counts = if snap.unix_view {
        format!(
            "{}  |  LISTEN {}  CONNECTED {}",
            group.sockets, group.listen, group.established
        )
    } else {
        let raw = if group.raw > 0 {
            format!("  RAW {}", group.raw)
        } else {
            String::new()
        };
        format!(
            "{}  |  TCP {}  UDP {}{raw}  |  LISTEN {}  ESTABLISHED {}",
            group.sockets, group.tcp, group.udp, group.listen, group.established
        )
    };
    lines.push(Line::from(vec![label("Sockets: "), Span::raw(counts)]));
    if !group.listening_paths.is_empty() {
        lines.push(Line::from(vec![
            label("Listening: "),
            Span::raw(join_limited(group.listening_paths.clone())),
        ]));
    }
    if !group.listening.is_empty() {
        let addrs = group
            .listening
            .iter()
            .map(|addr| format_socket_addr(*addr))
            .collect();
        lines.push(Line::from(vec![
            label("Listening: "),
            Span::raw(join_limited(addrs)),
        ]));
    }
    if !group.remote_hosts.is_empty() {
        let hosts = group
            .remote_hosts
            .iter()
            .map(|(ip, n)| {
                // The host name, when looked up (`r`).
                let host = snap
                    .sockets
                    .iter()
                    .find(|s| s.unix.is_none() && display_ip(s.remote_addr) == *ip)
                    .and_then(|s| s.remote_host.clone())
                    .unwrap_or_else(|| ip.to_string());
                if *n > 1 {
                    format!("{host} ×{n}")
                } else {
                    host
                }
            })
            .collect();
        lines.push(Line::from(vec![
            label("Talking to: "),
            Span::raw(join_limited(hosts)),
        ]));
    }
    if let Some(rate) = group.rate.filter(|r| r.down >= 1.0 || r.up >= 1.0) {
        lines.push(Line::from(vec![
            label("Traffic: "),
            Span::raw(format!(
                "↓ {}/s  ↑ {}/s",
                format_total(rate.down),
                format_total(rate.up)
            )),
        ]));
    }
    if let Some(history) = snap.history {
        lines.extend(history_lines(history, snap.history_span));
    }
    lines.push(Line::from(Span::styled(
        "Enter lists these sockets.",
        Style::default().fg(Color::DarkGray),
    )));
    lines
}

/// Renders the `[i]` inspector pane from lines built by [`inspector_lines`] or
/// [`group_inspector_lines`].
fn render_inspector(frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>, grouped: bool) {
    let title = if grouped {
        "Process Details [i]"
    } else {
        "Socket Details [i]"
    };
    let inspector =
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(inspector, area);
}

/// Draws the top bar with visible socket count, active filters, cadence, and live/paused badge.
/// One `label: value` part of the header, and how readily it is left out when space runs short.
struct HeaderField {
    text: String,
    /// Fields with a lower rank are left out first; `None` is always shown.
    drop_rank: Option<u8>,
}

/// Builds the header's fields in display order: the counts, then filter, proto, sort, search and
/// interval.
///
/// When the header is too wide, the interval goes first, then settings still at their defaults,
/// then active settings. The counts and a search being typed always stay.
fn header_fields(snap: &UiSnapshot<'_>) -> Vec<HeaderField> {
    let keep = |text: String| HeaderField {
        text,
        drop_rank: None,
    };
    // Settings at their default rank below any that the user has changed.
    let setting = |text: String, is_default: bool, rank: u8| HeaderField {
        text,
        drop_rank: Some(if is_default { rank } else { rank + 4 }),
    };

    let mut fields = match snap.groups {
        // The process view counts processes and the sockets they hold.
        Some(groups) => vec![
            keep(format!("processes: {}", groups.len())),
            keep(format!("sockets: {}", snap.sockets.len())),
        ],
        None => vec![keep(format!("shown: {}", snap.sockets.len()))],
    };
    fields.push(setting(
        format!("filter: {}", snap.filter_label),
        snap.filter_label == "ALL",
        4,
    ));
    fields.push(setting(
        format!("proto: {}", snap.proto_label),
        snap.proto_label == "ALL",
        3,
    ));
    // The process view is always sorted by socket count, so its sort label is never a choice.
    let (sort_label, sort_default) = match snap.groups {
        Some(_) => (snap.sort_label, snap.sort_label == "SOCKETS"),
        None => (snap.sort_label, snap.sort_label == "DEFAULT"),
    };
    fields.push(setting(format!("sort: {sort_label}"), sort_default, 2));
    // Show a trailing cursor block while typing a search query, or "-" when idle and empty.
    fields.push(if snap.searching {
        keep(format!("search: {}_", snap.search_query))
    } else if snap.search_query.is_empty() {
        setting("search: -".to_string(), true, 1)
    } else {
        setting(format!("search: {}", snap.search_query), false, 1)
    });
    fields.push(HeaderField {
        text: format!("interval: {}ms", snap.interval_ms),
        drop_rank: Some(0),
    });
    fields
}

/// Leaves out header fields, lowest rank first, until the header fits in `width` columns.
/// `fixed` is the width of everything else on the line (the title, LIVE or PAUSED, and so on).
fn fit_header_fields(mut fields: Vec<HeaderField>, fixed: usize, width: usize) -> Vec<String> {
    // Each field is drawn as `| text `.
    let total = |fields: &[HeaderField]| -> usize {
        fixed
            + fields
                .iter()
                .map(|f| Span::raw(f.text.as_str()).width() + 3)
                .sum::<usize>()
    };
    while total(&fields) > width {
        let Some(pos) = fields
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.drop_rank.map(|rank| (rank, i)))
            .min()
            .map(|(_, i)| i)
        else {
            break;
        };
        fields.remove(pos);
    }
    fields.into_iter().map(|f| f.text).collect()
}

fn render_header(frame: &mut Frame, area: Rect, snap: &UiSnapshot<'_>) {
    let title = Span::styled(
        " SocketTop ",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let owner = snap
        .owner_filter
        .map(|owner| format!("process: {owner} [Esc] | "));
    let status = if snap.paused { "PAUSED" } else { "LIVE" };

    // Fit the fields so LIVE or PAUSED and any notice stay on screen; the borders take 2.
    // A notice is short-lived but answers a key press, so other fields make room for it.
    let notice_width = snap.notice.map_or(0, |n| Span::raw(n).width() + 3);
    let fixed = title.width()
        + 2
        + owner.as_deref().map_or(0, |o| Span::raw(o).width())
        + status.len()
        + notice_width;
    let shown = fit_header_fields(
        header_fields(snap),
        fixed,
        usize::from(area.width.saturating_sub(2)),
    );
    let fields: String = shown.iter().map(|text| format!("| {text} ")).collect();

    let mut spans = vec![title, Span::raw(format!("{fields}| "))];

    // After `Enter` on a process, say which one the list is narrowed to and how to go back.
    if let Some(owner) = owner {
        spans.push(Span::styled(owner, Style::default().fg(Color::Cyan)));
    }

    if snap.paused {
        spans.push(Span::styled(
            "PAUSED",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        // Red, like an "on air" light; green stays for healthy connections in the table.
        spans.push(Span::styled("LIVE", Style::default().fg(Color::Red)));
    }

    // Confirms an action such as `y` copying an address, for a couple of seconds.
    if let Some(notice) = snap.notice {
        spans.push(Span::styled(
            format!(" | {notice}"),
            Style::default().fg(Color::Cyan),
        ));
    }

    // Briefly explain the `-` rows after launch; the inspector explains them after that.
    if let Some(count) = snap.hidden_owner_hint {
        spans.push(Span::styled(
            format!(" | {}", hidden_owner_hint_text(count)),
            Style::default().fg(Color::Yellow),
        ));
    }

    // Flag stale data so a failed `/proc` read is visible instead of silently freezing the table.
    if let Some(err) = snap.refresh_error {
        spans.push(Span::styled(
            format!(" | refresh failed, showing last snapshot: {err}"),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
    }

    let line = Line::from(spans);
    let header = Paragraph::new(line).block(Block::default().borders(Borders::ALL).title("Status"));
    frame.render_widget(header, area);
}

/// Removes every colour for `NO_COLOR`, keeping bold and the other text styles. Cells drawn on a
/// background colour (the selected row) are reversed instead, so the selection stays visible.
fn strip_colors(buf: &mut Buffer) {
    for cell in buf.content.iter_mut() {
        if cell.bg != Color::Reset {
            cell.modifier.insert(Modifier::REVERSED);
        }
        cell.fg = Color::Reset;
        cell.bg = Color::Reset;
    }
}

/// The selected row: white bold text on dark grey. The text colour is set rather than left to the
/// terminal, whose own may be dark on a light theme and unreadable on the grey bar; coloured cells
/// such as the state keep their colour.
fn selected_row_style() -> Style {
    Style::default()
        .fg(Color::White)
        .bg(Color::DarkGray)
        .add_modifier(Modifier::BOLD)
}

/// Fixed widths of the table's other columns. The first holds the `●` marking new connections.
const NEW_MARK_WIDTH: u16 = 1;
const PROTO_WIDTH: u16 = 7;
const STATE_WIDTH: u16 = 13;
/// STATE column on narrow terminals, with `ESTABLISHED` and `DISCONNECTING` shortened.
const SHORT_STATE_WIDTH: u16 = 10;
const PID_WIDTH: u16 = 9;
const PROCESS_MIN_WIDTH: u16 = 12;
/// Width of a full process name: Linux cuts them to 15 characters. Host names in REMOTE leave
/// PROCESS at least this much.
const PROCESS_NAME_WIDTH: u16 = 15;
/// PROCESS column's minimum once every other column has been given up.
const NARROW_PROCESS_MIN_WIDTH: u16 = 8;
/// PROCESS column in the Unix view: a full 15-character name plus a `(+N)` shared count.
const UNIX_PROCESS_WIDTH: u16 = 21;
/// PROCESS column in the Unix view on narrow terminals: a full name, without the count.
const NARROW_UNIX_PROCESS_WIDTH: u16 = 15;
/// Room the PATH column needs before the Unix view gives up another column for it.
const UNIX_PATH_MIN_WIDTH: u16 = 20;

/// A column of the socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketColumn {
    /// The `●` marking a new connection.
    Mark,
    Proto,
    /// Unix socket type.
    Kind,
    State,
    Local,
    Remote,
    /// Unix socket path.
    Path,
    /// Live download and upload speed of a TCP connection.
    Traffic,
    Pid,
    Process,
}

/// The socket table's columns for a given width, and how wide the flexible ones are.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketLayout {
    columns: Vec<SocketColumn>,
    /// `true` when the STATE column is narrow and long state names are shortened.
    short_state: bool,
    /// Width of the LOCAL column, and of REMOTE when it shows no host names (TCP and UDP view).
    addr_width: u16,
    /// Width of the REMOTE column: wider than LOCAL when host names need the room.
    remote_width: u16,
    /// Width of the PROCESS column: its minimum in the TCP and UDP view, where it takes the
    /// remaining space, and its fixed width in the Unix view, where PATH takes the rest.
    process_width: u16,
}

impl SocketLayout {
    /// Width of one non-flexible column.
    fn width(&self, column: SocketColumn) -> u16 {
        match column {
            SocketColumn::Mark => NEW_MARK_WIDTH,
            SocketColumn::Proto => PROTO_WIDTH,
            SocketColumn::Kind => UNIX_KIND_WIDTH as u16,
            SocketColumn::State if self.short_state => SHORT_STATE_WIDTH,
            SocketColumn::State => STATE_WIDTH,
            SocketColumn::Local => self.addr_width,
            SocketColumn::Remote => self.remote_width,
            SocketColumn::Path => 0,
            SocketColumn::Traffic => TRAFFIC_WIDTH,
            SocketColumn::Pid => PID_WIDTH,
            SocketColumn::Process => self.process_width,
        }
    }

    /// Room in a table `table_width` wide left for the flexible columns (the two address
    /// columns, or PATH): what the borders (2), the `▸ ` marker (2), one space between columns,
    /// and every other column don't use.
    fn room(&self, table_width: u16) -> u16 {
        let flexible = |c: &&SocketColumn| {
            matches!(
                c,
                SocketColumn::Local | SocketColumn::Remote | SocketColumn::Path
            )
        };
        let fixed: u16 = self
            .columns
            .iter()
            .filter(|c| !flexible(c))
            .map(|c| self.width(*c))
            .sum();
        let gaps = self.columns.len() as u16 - 1;
        table_width.saturating_sub(4 + gaps + fixed)
    }

    /// Constraints for ratatui, in column order.
    fn constraints(&self) -> Vec<Constraint> {
        self.columns
            .iter()
            .map(|&c| match c {
                SocketColumn::Path => Constraint::Fill(1),
                SocketColumn::Process if !self.columns.contains(&SocketColumn::Path) => {
                    Constraint::Min(self.process_width)
                }
                _ => Constraint::Length(self.width(c)),
            })
            .collect()
    }
}

/// Picks the socket table's columns for a table `table_width` wide. Rather than squeezing every
/// column until addresses and paths are cut off, narrow terminals give up whole columns, least
/// useful first: PROTO (or PID in the Unix view), then PID, then the long state names.
///
/// `wanted_addr` is the width that fits every address; the address columns get that much when
/// there's room, and at least [`MIN_ADDR_WIDTH`] before another column is given up.
/// `wanted_remote` is the width REMOTE would like for host names (`wanted_addr` without them):
/// it takes room the PROCESS column doesn't need, but never pushes out a column, so a long
/// name is shortened instead.
fn socket_layout(
    table_width: u16,
    wanted_addr: usize,
    wanted_remote: usize,
    unix: bool,
    traffic: bool,
) -> SocketLayout {
    use SocketColumn::*;
    let layout = |columns: &[SocketColumn], short_state, process_width| SocketLayout {
        columns: columns.to_vec(),
        short_state,
        addr_width: 0,
        remote_width: 0,
        process_width,
    };

    if unix {
        let options = [
            layout(
                &[Mark, Kind, State, Path, Pid, Process],
                false,
                UNIX_PROCESS_WIDTH,
            ),
            layout(
                &[Mark, Kind, State, Path, Process],
                false,
                UNIX_PROCESS_WIDTH,
            ),
        ];
        return options
            .into_iter()
            .find(|l| l.room(table_width) >= UNIX_PATH_MIN_WIDTH)
            .unwrap_or_else(|| {
                layout(
                    &[Mark, Kind, State, Path, Process],
                    true,
                    NARROW_UNIX_PROCESS_WIDTH,
                )
            });
    }

    let wanted = u16::try_from(wanted_addr).unwrap_or(u16::MAX);
    let wanted_remote = u16::try_from(wanted_remote).unwrap_or(u16::MAX).max(wanted);
    let with_addresses = |mut l: SocketLayout, min: u16| {
        let room = l.room(table_width);
        let room_each = room / 2;
        (room_each >= min).then(|| {
            l.addr_width = wanted.min(room_each).max(min);
            // REMOTE gets what LOCAL leaves, up to what its host names need, but leaves PROCESS
            // room for a full process name (Linux cuts them to 15 characters).
            let spare = (room - l.addr_width)
                .saturating_sub(PROCESS_NAME_WIDTH.saturating_sub(l.process_width));
            l.remote_width = wanted_remote.min(spare).max(l.addr_width);
            l
        })
    };
    // TRAFFIC is shown only while the addresses still get their full width: it is the first
    // column to go on a narrower terminal.
    if traffic {
        let full_addr = wanted.max(MIN_ADDR_WIDTH as u16);
        if let Some(l) = with_addresses(
            layout(
                &[Mark, Proto, State, Local, Remote, Traffic, Pid, Process],
                false,
                PROCESS_MIN_WIDTH,
            ),
            full_addr,
        ) {
            return l;
        }
    }
    let options = [
        layout(
            &[Mark, Proto, State, Local, Remote, Pid, Process],
            false,
            PROCESS_MIN_WIDTH,
        ),
        layout(
            &[Mark, State, Local, Remote, Pid, Process],
            false,
            PROCESS_MIN_WIDTH,
        ),
        layout(
            &[Mark, State, Local, Remote, Process],
            false,
            PROCESS_MIN_WIDTH,
        ),
        layout(
            &[Mark, State, Local, Remote, Process],
            true,
            PROCESS_MIN_WIDTH,
        ),
    ];
    options
        .into_iter()
        .find_map(|l| with_addresses(l, MIN_ADDR_WIDTH as u16))
        // Too narrow even for that: give the addresses everything but a short process name.
        .unwrap_or_else(|| {
            with_addresses(
                layout(
                    &[Mark, State, Local, Remote, Process],
                    true,
                    NARROW_PROCESS_MIN_WIDTH,
                ),
                1,
            )
            .unwrap_or_else(|| {
                let mut l = layout(&[Mark, State, Local, Remote, Process], true, 1);
                l.addr_width = 1;
                l.remote_width = 1;
                l
            })
        })
}

/// A socket's state label, shortened for a narrow STATE column.
fn state_label(sock: &SocketEntry, short: bool) -> &'static str {
    match display_state_for_proto(sock.proto, sock.state) {
        "ESTABLISHED" if short => "ESTAB",
        "DISCONNECTING" if short => "DISCONN",
        label => label,
    }
}

/// Heading of a socket table column.
fn socket_heading(column: SocketColumn) -> &'static str {
    match column {
        SocketColumn::Mark => "",
        SocketColumn::Proto => "PROTO",
        SocketColumn::Kind => "TYPE",
        SocketColumn::State => "STATE",
        SocketColumn::Local => "LOCAL",
        SocketColumn::Remote => "REMOTE",
        SocketColumn::Path => "PATH",
        SocketColumn::Traffic => "TRAFFIC",
        SocketColumn::Pid => "PID",
        SocketColumn::Process => "PROCESS",
    }
}

/// Draws the stateful socket table with selection highlighting and scroll tracking.
fn render_socket_table(
    frame: &mut Frame,
    area: Rect,
    snap: &UiSnapshot<'_>,
    table_state: &mut TableState,
) {
    let layout = socket_layout(
        area.width,
        snap.addr_width,
        snap.remote_width,
        snap.unix_view,
        snap.show_traffic,
    );
    let header_cells = layout.columns.iter().map(|&column| {
        Cell::from(socket_heading(column)).style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    });
    let header = Row::new(header_cells).height(1);

    let rows = snap.sockets.iter().map(|sock| {
        // Mark connections opened in the last few seconds; their whole row is bold.
        let is_new = snap.new_sockets.contains(&socket_key(sock));
        let row_style = if is_new {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };

        let cells = layout.columns.iter().map(|&column| match column {
            SocketColumn::Mark if is_new => {
                Cell::from("●").style(Style::default().fg(Color::Green))
            }
            SocketColumn::Mark => Cell::from(""),
            SocketColumn::Proto => Cell::from(sock.proto),
            SocketColumn::Kind => Cell::from(sock.unix.as_ref().map_or("-", |u| u.kind.as_str())),
            SocketColumn::State => Cell::from(state_label(sock, layout.short_state))
                .style(state_style(sock.proto, &sock.state)),
            SocketColumn::Local => {
                Cell::from(format_addr(snap.services, sock.proto, sock.local_addr))
            }
            SocketColumn::Remote => match sock.remote_host.as_deref() {
                // A host name keeps its end (the domain and port) when it is too long.
                Some(host) => Cell::from(keep_end(
                    &format_endpoint(snap.services, sock.proto, sock.remote_addr, Some(host)),
                    usize::from(layout.remote_width),
                ))
                .style(Style::default().fg(Color::Cyan)),
                None => Cell::from(format_addr(snap.services, sock.proto, sock.remote_addr)),
            },
            // Unnamed sockets (most client ends) have no path.
            SocketColumn::Path => match sock.unix.as_ref().and_then(|u| u.path.as_deref()) {
                Some(path) => Cell::from(path.to_string()),
                None => Cell::from("-").style(Style::default().fg(Color::DarkGray)),
            },
            // Sockets held by the kernel (such as TIME-WAIT) or restricted PIDs may have no match.
            SocketColumn::Traffic => {
                Cell::from(traffic_cell_text(sock.traffic.and_then(|t| t.rate)))
            }
            SocketColumn::Pid => Cell::from(
                primary_owner(snap.proc_map, sock.inode)
                    .map_or("-".to_string(), |p| p.pid.to_string()),
            ),
            SocketColumn::Process => Cell::from(
                owner_label(snap.proc_map, sock.inode).unwrap_or_else(|| "-".to_string()),
            ),
        });
        Row::new(cells.collect::<Vec<_>>()).style(row_style)
    });

    let table = Table::new(rows, layout.constraints())
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(if snap.unix_view {
                    "Unix sockets"
                } else {
                    "Sockets"
                }),
        )
        .row_highlight_style(selected_row_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, table_state);
}

/// A count column of the process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupColumn {
    Sockets,
    Tcp,
    Udp,
    Listen,
    Established,
    Hosts,
    /// Connected Unix sockets: `Established` under its Unix name.
    Connected,
    /// Combined live speed of the process's TCP connections.
    Traffic,
}

impl GroupColumn {
    /// Heading, which also sets the column's width.
    fn heading(self) -> &'static str {
        match self {
            Self::Sockets => "SOCKETS",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Listen => "LISTEN",
            Self::Established => "ESTAB",
            Self::Hosts => "HOSTS",
            Self::Connected => "CONNECTED",
            Self::Traffic => "TRAFFIC",
        }
    }

    /// Width of the column.
    fn width(self) -> u16 {
        match self {
            Self::Traffic => TRAFFIC_WIDTH,
            _ => self.heading().len() as u16,
        }
    }

    /// The group's cell text for this column.
    fn text(self, group: &ProcessGroup) -> String {
        match self {
            Self::Traffic => traffic_cell_text(group.rate),
            _ => self.value(group).to_string(),
        }
    }

    /// The group's value for this column.
    fn value(self, group: &ProcessGroup) -> usize {
        match self {
            Self::Sockets => group.sockets,
            Self::Tcp => group.tcp,
            Self::Udp => group.udp,
            Self::Listen => group.listen,
            Self::Established | Self::Connected => group.established,
            Self::Hosts => group.remote_hosts.len(),
            Self::Traffic => 0,
        }
    }
}

/// Width of the process table's PID column: the largest Linux PID (4194304) has 7 digits.
const GROUP_PID_WIDTH: u16 = 7;

/// Spaces between the process table's columns, so a count never runs into the name after it.
const GROUP_COLUMN_SPACING: u16 = 2;

/// Width kept for the process table's PROCESS column: Linux cuts process names to 15 bytes, so a
/// name is never cut off; count columns are dropped first.
const GROUP_NAME_WIDTH: u16 = 15;

/// Picks the count columns that fit in a table `table_width` wide, so PIDs and process names are
/// never cut off: TCP and UDP are dropped first, then HOSTS.
fn group_columns(table_width: u16, unix_view: bool, traffic: bool) -> Vec<GroupColumn> {
    use GroupColumn::*;
    // Borders (2) and the `▸ ` marker (2), plus the new-connection mark, PID, and PROCESS columns
    // with the gap after each of the first two.
    let gap = GROUP_COLUMN_SPACING;
    let fixed = 2 + 2 + (NEW_MARK_WIDTH + gap) + (GROUP_PID_WIDTH + gap) + GROUP_NAME_WIDTH;
    let width =
        |cols: &[GroupColumn]| -> u16 { cols.iter().map(|c| c.width() + gap).sum::<u16>() + fixed };
    let options = if unix_view {
        vec![vec![Sockets, Listen, Connected], vec![Sockets, Listen]]
    } else if traffic {
        // TRAFFIC is dropped before any count.
        vec![
            vec![Sockets, Tcp, Udp, Listen, Established, Hosts, Traffic],
            vec![Sockets, Tcp, Udp, Listen, Established, Hosts],
            vec![Sockets, Listen, Established, Hosts],
            vec![Sockets, Listen, Established],
        ]
    } else {
        vec![
            vec![Sockets, Tcp, Udp, Listen, Established, Hosts],
            vec![Sockets, Listen, Established, Hosts],
            vec![Sockets, Listen, Established],
        ]
    };
    options
        .into_iter()
        .find(|cols| width(cols) <= table_width)
        .unwrap_or_else(|| vec![Sockets])
}

/// Draws the `P` view: one row per process with its socket counts.
fn render_group_table(
    frame: &mut Frame,
    area: Rect,
    snap: &UiSnapshot<'_>,
    groups: &[ProcessGroup],
    table_state: &mut TableState,
) {
    let columns = group_columns(area.width, snap.unix_view, snap.show_traffic);
    let heading = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    // Counts are right-aligned so their digits line up.
    let mut header_cells = vec![Cell::from(""), Cell::from("PID").style(heading)];
    header_cells.extend(
        columns
            .iter()
            .map(|c| Cell::from(Line::from(c.heading()).right_aligned()).style(heading)),
    );
    header_cells.push(Cell::from("PROCESS").style(heading));
    let header = Row::new(header_cells).height(1);

    let rows = groups.iter().map(|group| {
        // Mark a process that opened a connection in the last few seconds.
        let is_new = group
            .socket_keys
            .iter()
            .any(|key| snap.new_sockets.contains(key));
        let (mark, row_style) = if is_new {
            (
                Cell::from("●").style(Style::default().fg(Color::Green)),
                Style::default().add_modifier(Modifier::BOLD),
            )
        } else {
            (Cell::from(""), Style::default())
        };
        let (pid, name) = match group.pid {
            Some(pid) => (pid.to_string(), Cell::from(group.name.clone())),
            None => (
                "-".to_string(),
                Cell::from("(no owner)").style(Style::default().fg(Color::DarkGray)),
            ),
        };

        let mut cells = vec![mark, Cell::from(pid)];
        cells.extend(
            columns
                .iter()
                .map(|c| Cell::from(Line::from(c.text(group)).right_aligned())),
        );
        cells.push(name);
        Row::new(cells).style(row_style)
    });

    let mut widths = vec![
        Constraint::Length(NEW_MARK_WIDTH),
        Constraint::Length(GROUP_PID_WIDTH),
    ];
    widths.extend(columns.iter().map(|c| Constraint::Length(c.width())));
    widths.push(Constraint::Min(GROUP_NAME_WIDTH));

    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(GROUP_COLUMN_SPACING)
        .block(Block::default().borders(Borders::ALL).title("Processes"))
        .row_highlight_style(selected_row_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, table_state);
}

/// One key hint in the footer.
struct Hint {
    key: &'static str,
    action: &'static str,
    /// Order in which hints are left out when the footer is too narrow, lowest first; `None`
    /// is always shown.
    drop_rank: Option<u8>,
}

const fn hint(key: &'static str, action: &'static str, drop_rank: Option<u8>) -> Hint {
    Hint {
        key,
        action,
        drop_rank,
    }
}

/// Key hints in the socket view. Each arrow is paired with its letter (`↑` with `k`, `↓` with
/// `j`). `?` lists every key, so the footer only needs the common ones.
const NORMAL_HINTS: &[Hint] = &[
    hint("↑k ↓j", "move", Some(9)),
    hint("/", "search", Some(10)),
    hint("f", "filter", Some(7)),
    hint("p", "proto", Some(8)),
    hint("s", "sort", Some(4)),
    hint("P", "processes", Some(6)),
    hint("i", "details", Some(5)),
    hint("n", "names", Some(1)),
    hint("y", "copy", Some(2)),
    hint("space", "pause", Some(3)),
    hint("?", "help", None),
    hint("q", "quit", None),
];

/// Key hints in the `P` process view.
const GROUP_HINTS: &[Hint] = &[
    hint("↑k ↓j", "move", Some(9)),
    hint("Enter", "its sockets", Some(10)),
    hint("P", "all sockets", Some(8)),
    hint("/", "search", Some(7)),
    hint("f", "filter", Some(5)),
    hint("p", "proto", Some(6)),
    hint("i", "details", Some(4)),
    hint("y", "copy", Some(2)),
    hint("space", "pause", Some(3)),
    hint("?", "help", None),
    hint("q", "quit", None),
];

/// Key hints while typing a search query.
const SEARCH_HINTS: &[Hint] = &[
    hint("type", "to search", Some(1)),
    hint("Bksp", "delete", Some(0)),
    hint("Enter", "keep", None),
    hint("Esc", "clear", None),
];

/// Key hint while the `?` key list is open.
const HELP_OPEN_HINTS: &[Hint] = &[hint("any key", "close", None)];

/// Width of a hint as drawn: the key, a space, and the action.
fn hint_width(hint: &Hint) -> usize {
    Span::raw(hint.key).width() + 1 + Span::raw(hint.action).width()
}

/// The hints that fit on one line `width` columns wide, in their original order: the lowest
/// ranked are left out first. Each hint takes two spaces before it.
fn fit_hints(hints: &[Hint], width: usize) -> Vec<&Hint> {
    let mut shown: Vec<&Hint> = hints.iter().collect();
    let total = |shown: &[&Hint]| shown.iter().map(|h| 2 + hint_width(h)).sum::<usize>();
    while total(&shown) > width {
        let Some(lowest) = shown
            .iter()
            .enumerate()
            .filter_map(|(i, h)| h.drop_rank.map(|rank| (rank, i)))
            .min()
            .map(|(_, i)| i)
        else {
            break;
        };
        shown.remove(lowest);
    }
    shown
}

/// Draws the key hints on one line: keys highlighted, actions plain, lowest-priority hints left
/// out when the terminal is narrow.
fn render_footer(frame: &mut Frame, area: Rect, hints: &[Hint]) {
    let key_style = Style::default()
        .fg(Color::Yellow)
        .add_modifier(Modifier::BOLD);
    let mut spans = Vec::new();
    for hint in fit_hints(hints, usize::from(area.width)) {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(hint.key, key_style));
        spans.push(Span::raw(" "));
        // The terminal's own text colour, so the hints read on light and dark themes alike.
        spans.push(Span::raw(hint.action));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Every key, for the `?` overlay: `("", title)` starts a section.
const HELP: &[(&str, &str)] = &[
    ("", "Move"),
    ("↑ k  ↓ j", "select the row above or below"),
    ("PgUp  PgDn", "move by one screen"),
    ("g Home  G End", "jump to the first or last row"),
    ("wheel, click", "scroll, or select the clicked row"),
    ("", "View"),
    ("/", "search as you type; Enter keeps it, Esc clears it"),
    ("f", "filter by state"),
    ("p", "protocol: all, TCP, UDP, raw, Unix"),
    ("s", "sort (processes: by sockets, traffic, or name)"),
    (
        "P",
        "one row per process; Enter lists its sockets, Esc goes back",
    ),
    ("i", "details of the selected row"),
    ("n", "service names (:https) or port numbers (:443)"),
    ("r", "host names for remote addresses (looked up via DNS)"),
    ("t", "show or hide live traffic"),
    ("c", "colours on or off"),
    ("", "Act"),
    ("y", "copy the address, Unix path, or (processes) PID"),
    ("Y", "copy the PID, or (processes) the command line"),
    ("space", "pause or resume refreshing"),
    ("q  Ctrl+C", "quit"),
];

/// Draws the `?` key list in a box over the middle of `area`.
fn render_help(frame: &mut Frame, area: Rect) {
    let key_width = HELP
        .iter()
        .map(|(key, _)| Span::raw(*key).width())
        .max()
        .unwrap_or(0);
    let lines: Vec<Line> = HELP
        .iter()
        .map(|&(key, text)| {
            if key.is_empty() {
                Line::from(Span::styled(
                    text,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                let pad = " ".repeat(key_width - Span::raw(key).width() + 2);
                Line::from(vec![
                    Span::styled(
                        format!("  {key}"),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!("{pad}{text}")),
                ])
            }
        })
        .collect();

    let content_width = lines.iter().map(Line::width).max().unwrap_or(0) as u16;
    let width = (content_width + 4).min(area.width);
    let height = (lines.len() as u16 + 2).min(area.height);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Keys ")
        .title_bottom(Line::from(" any key closes ").right_aligned());
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(block.padding(ratatui::widgets::Padding::horizontal(1))),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_map::ProcessInfo;
    use ratatui::style::{Color, Style};

    #[test]
    fn styles_udp_and_udp6_unconn_distinctly_from_tcp_close() {
        let udp_unconn = state_style("udp", &TcpState::Close);
        let udp6_unconn = state_style("udp6", &TcpState::Close);
        let tcp_close = state_style("tcp", &TcpState::Close);

        assert_eq!(udp_unconn, Style::default().fg(Color::Cyan));
        assert_eq!(udp6_unconn, Style::default().fg(Color::Cyan));
        assert_ne!(udp_unconn, tcp_close);
    }

    #[test]
    fn styles_common_tcp_states_as_expected() {
        assert_eq!(
            state_style("tcp", &TcpState::Established),
            Style::default().fg(Color::Green)
        );
        assert_eq!(
            state_style("tcp6", &TcpState::Listen),
            Style::default().fg(Color::Yellow)
        );
        assert_eq!(
            state_style("tcp", &TcpState::CloseWait),
            Style::default().fg(Color::Red)
        );
        assert_eq!(
            state_style("tcp", &TcpState::TimeWait),
            Style::default().fg(Color::Magenta)
        );
        assert_eq!(
            state_style("udp", &TcpState::Established),
            Style::default().fg(Color::Green)
        );
    }

    #[test]
    fn renders_selected_socket_details_in_inspector() {
        use ratatui::{Terminal, backend::TestBackend};

        // Build a dual-stack IPv4-mapped IPv6 socket fixture with mapped PID metadata.
        let sock = SocketEntry {
            proto: "tcp6",
            local_addr: "[::ffff:192.168.1.42]:8443".parse().unwrap(),
            remote_addr: "[::ffff:10.0.0.15]:51514".parse().unwrap(),
            state: TcpState::Established,
            uid: Some(1000),
            inode: 98765,
            tx_queue: 2048,
            rx_queue: 12,
            unix: None,
            traffic: None,
            remote_host: None,
        };

        // Two processes share the socket, as after a fork.
        let mut proc_map = HashMap::new();
        proc_map.insert(
            98765,
            vec![
                ProcessInfo {
                    pid: 4321,
                    name: "sshd".to_string(),
                    cmdline: Some("sshd: /usr/bin/sshd -D".to_string()),
                },
                ProcessInfo {
                    pid: 4400,
                    name: "sshd".to_string(),
                    cmdline: Some("sshd: alice@pts/0".to_string()),
                },
            ],
        );
        let user_names = HashMap::from([(1000, "alice".to_string())]);

        let snap = UiSnapshot {
            sockets: std::slice::from_ref(&sock),
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "All",
            proto_label: "All",
            sort_label: "None",
            search_query: "",
            searching: false,
            show_inspector: true,
            selected_socket: Some(&sock),
            refresh_error: None,
            addr_width: MIN_ADDR_WIDTH,
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &HashSet::new(),
            groups: None,
            selected_group: None,
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };

        // Render into a wide-enough in-memory buffer so addresses and labels do not clip.
        let backend = TestBackend::new(120, 12);
        let mut terminal = Terminal::new(backend).unwrap();

        terminal
            .draw(|frame| {
                render_inspector(frame, frame.area(), inspector_lines(&snap), false);
            })
            .unwrap();

        // Flatten the terminal grid into lines for substring assertions.
        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                rendered.push_str(buf[(x, y)].symbol());
            }
            rendered.push('\n');
        }

        assert!(rendered.contains("alice (1000)"));
        assert!(rendered.contains("98765"));
        // Display form first, exact kernel form alongside because they differ.
        assert!(rendered.contains("192.168.1.42:8443  (exact: [::ffff:192.168.1.42]:8443)"));
        assert!(rendered.contains("[::ffff:10.0.0.15]:51514"));
        assert!(rendered.contains("send 2.0 KiB  |  receive 12 B"));
        assert!(rendered.contains("sshd (PID 4321)"));
        assert!(rendered.contains("sshd: /usr/bin/sshd -D"));
        assert!(rendered.contains("with 1 other process"));
        assert!(rendered.contains("sshd (PID 4400)  sshd: alice@pts/0"));
    }

    #[test]
    fn formats_queue_sizes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(3 * 1_048_576), "3.0 MiB");
    }

    #[test]
    fn header_reports_refresh_error() {
        use ratatui::{Terminal, backend::TestBackend};

        let proc_map = HashMap::new();
        let user_names = HashMap::new();
        let snap = UiSnapshot {
            sockets: &[],
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "ALL",
            proto_label: "ALL",
            sort_label: "DEFAULT",
            search_query: "",
            searching: false,
            show_inspector: false,
            selected_socket: None,
            refresh_error: Some("permission denied"),
            addr_width: MIN_ADDR_WIDTH,
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &HashSet::new(),
            groups: None,
            selected_group: None,
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };

        let mut terminal = Terminal::new(TestBackend::new(200, 3)).unwrap();
        terminal
            .draw(|frame| render_header(frame, frame.area(), &snap))
            .unwrap();

        let buf = terminal.backend().buffer();
        let rendered: String = (0..buf.area.width)
            .map(|x| buf[(x, 1)].symbol().to_string())
            .collect();
        assert!(rendered.contains("refresh failed"));
        assert!(rendered.contains("permission denied"));
    }

    #[test]
    fn footer_fits_one_line_and_keeps_help_and_quit() {
        let keys = |width| {
            fit_hints(NORMAL_HINTS, width)
                .iter()
                .map(|h| h.key)
                .collect::<Vec<_>>()
        };
        // Wide: every hint, in order.
        assert_eq!(keys(200).len(), NORMAL_HINTS.len());
        // 124 columns (the README screenshot's width) fits every hint on one line.
        assert_eq!(keys(124).len(), NORMAL_HINTS.len());
        // Narrower: the least used go first, order is kept, and `?` and `q` always stay.
        let at_80 = keys(80);
        assert!(at_80.len() < NORMAL_HINTS.len());
        assert!(!at_80.contains(&"n") && !at_80.contains(&"y"));
        assert_eq!(at_80[0], "↑k ↓j");
        assert_eq!(&at_80[at_80.len() - 2..], ["?", "q"]);
        assert_eq!(keys(10), ["?", "q"]);
        for width in [20, 40, 60, 80, 100] {
            let used: usize = fit_hints(NORMAL_HINTS, width)
                .iter()
                .map(|h| 2 + hint_width(h))
                .sum();
            assert!(used <= width, "{width}: {used}");
        }
    }

    #[test]
    fn help_overlay_lists_every_key() {
        use ratatui::{Terminal, backend::TestBackend};
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal
            .draw(|frame| render_help(frame, frame.area()))
            .unwrap();
        let buf = terminal.backend().buffer();
        let text: String = (0..buf.area.height)
            .flat_map(|y| (0..buf.area.width).map(move |x| (x, y)))
            .map(|(x, y)| buf[(x, y)].symbol().to_string())
            .collect();
        for (key, desc) in HELP {
            assert!(text.contains(desc), "missing {desc}");
            assert!(text.contains(key), "missing {key}");
        }
        assert!(text.contains("any key closes"));
    }

    #[test]
    fn socket_table_gives_up_whole_columns_when_narrow() {
        use crate::net_sockets::MAX_ADDR_WIDTH;
        use SocketColumn::*;
        let columns =
            |width, unix| socket_layout(width, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, unix, false).columns;

        // Wide terminal: every column, and addresses as wide as they need.
        assert_eq!(socket_layout(200, 30, 30, false, false).addr_width, 30);
        assert_eq!(
            socket_layout(200, MAX_ADDR_WIDTH, MAX_ADDR_WIDTH, false, false).addr_width,
            MAX_ADDR_WIDTH as u16
        );
        // 120 columns leaves (120 - 52) / 2 = 34 per address column, still with every column.
        let at_120 = socket_layout(120, MAX_ADDR_WIDTH, MAX_ADDR_WIDTH, false, false);
        assert_eq!(at_120.addr_width, 34);
        assert_eq!(
            at_120.columns,
            [Mark, Proto, State, Local, Remote, Pid, Process]
        );

        // Each step gives up a column exactly when the IPv4 width (22) no longer fits.
        assert_eq!(
            columns(96, false),
            [Mark, Proto, State, Local, Remote, Pid, Process]
        );
        assert_eq!(
            columns(95, false),
            [Mark, State, Local, Remote, Pid, Process]
        );
        assert_eq!(
            columns(88, false),
            [Mark, State, Local, Remote, Pid, Process]
        );
        assert_eq!(columns(87, false), [Mark, State, Local, Remote, Process]);
        assert!(!socket_layout(78, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, false).short_state);
        assert!(socket_layout(77, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, false).short_state);

        // 65 columns: the addresses get 19 each, enough for `192.168.2.102:44276`.
        let at_65 = socket_layout(65, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, false);
        assert_eq!(at_65.addr_width, 19);
        assert_eq!(at_65.process_width, NARROW_PROCESS_MIN_WIDTH);

        // Unix view: PID goes first, then the long state names and the shared count.
        assert_eq!(columns(82, true), [Mark, Kind, State, Path, Pid, Process]);
        assert_eq!(columns(81, true), [Mark, Kind, State, Path, Process]);
        assert!(!socket_layout(72, 0, 0, true, false).short_state);
        let narrow_unix = socket_layout(71, 0, 0, true, false);
        assert!(narrow_unix.short_state);
        assert_eq!(narrow_unix.process_width, NARROW_UNIX_PROCESS_WIDTH);
    }

    #[test]
    fn narrow_socket_table_keeps_full_addresses() {
        use ratatui::{Terminal, backend::TestBackend};

        let sock = SocketEntry {
            proto: "tcp",
            local_addr: "192.168.2.102:44276".parse().unwrap(),
            remote_addr: "35.186.224.24:443".parse().unwrap(),
            state: TcpState::Established,
            uid: Some(1000),
            inode: 7,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        };
        let proc_map = HashMap::from([(
            7,
            vec![ProcessInfo {
                pid: 23565,
                name: "Discord".to_string(),
                cmdline: None,
            }],
        )]);
        let user_names = HashMap::new();
        let new_sockets = HashSet::new();
        let snap = UiSnapshot {
            sockets: std::slice::from_ref(&sock),
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "ALL",
            proto_label: "ALL",
            sort_label: "DEFAULT",
            search_query: "",
            searching: false,
            show_inspector: false,
            selected_socket: None,
            refresh_error: None,
            addr_width: MIN_ADDR_WIDTH,
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &new_sockets,
            groups: None,
            selected_group: None,
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };
        let mut terminal = Terminal::new(TestBackend::new(65, 6)).unwrap();
        terminal
            .draw(|frame| {
                render_socket_table(frame, frame.area(), &snap, &mut TableState::default());
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let line = |y| {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol().to_string())
                .collect::<String>()
        };
        let (header, row) = (line(1), line(2));
        assert!(
            !header.contains("PROTO") && !header.contains(" PID"),
            "{header}"
        );
        assert!(row.contains("ESTAB "), "{row}");
        assert!(row.contains("192.168.2.102:44276"), "{row}");
        assert!(row.contains("35.186.224.24:443"), "{row}");
        assert!(row.contains("Discord"), "{row}");
    }

    #[test]
    fn renders_long_ipv6_address_in_full() {
        use ratatui::{Terminal, backend::TestBackend};

        let addr = "[2a00:1450:4009:81f::200e]:443";
        let sock = SocketEntry {
            proto: "tcp6",
            local_addr: "[2001:db8::5]:51514".parse().unwrap(),
            remote_addr: addr.parse().unwrap(),
            state: TcpState::Established,
            uid: Some(1000),
            inode: 7,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        };
        let proc_map = HashMap::new();
        let user_names = HashMap::new();
        let snap = UiSnapshot {
            sockets: std::slice::from_ref(&sock),
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "ALL",
            proto_label: "ALL",
            sort_label: "DEFAULT",
            search_query: "",
            searching: false,
            show_inspector: false,
            selected_socket: None,
            refresh_error: None,
            addr_width: crate::net_sockets::address_column_width(std::slice::from_ref(&sock)),
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &HashSet::new(),
            groups: None,
            selected_group: None,
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };

        let mut terminal = Terminal::new(TestBackend::new(120, 6)).unwrap();
        let mut state = TableState::default();
        terminal
            .draw(|frame| render_socket_table(frame, frame.area(), &snap, &mut state))
            .unwrap();

        let buf = terminal.backend().buffer();
        let row: String = (0..buf.area.width)
            .map(|x| buf[(x, 2)].symbol().to_string())
            .collect();
        // With the old fixed 22-character column this was cut to "[2a00:1450:4009:81f::2".
        assert!(row.contains(addr), "address cut off: {row:?}");
    }

    #[test]
    fn explains_missing_owners() {
        assert_eq!(
            missing_owner_text(0, false),
            "none (kernel-held socket, such as TIME-WAIT)"
        );
        assert_eq!(
            missing_owner_text(42, false),
            "hidden: owned by another user (run with sudo to see it)"
        );
        // Root never gets told to use sudo.
        assert_eq!(
            missing_owner_text(42, true),
            "unknown (the process exited or could not be read)"
        );
    }

    #[test]
    fn hint_text_handles_singular_and_plural() {
        assert_eq!(
            hidden_owner_hint_text(1),
            "1 owner hidden - run with sudo to see it"
        );
        assert_eq!(
            hidden_owner_hint_text(12),
            "12 owners hidden - run with sudo to see them"
        );
    }

    #[test]
    fn marks_new_connections_with_a_dot() {
        use ratatui::{Terminal, backend::TestBackend};

        let make = |port: u16, inode: u64| SocketEntry {
            proto: "tcp",
            local_addr: format!("127.0.0.1:{port}").parse().unwrap(),
            remote_addr: "0.0.0.0:0".parse().unwrap(),
            state: TcpState::Listen,
            uid: Some(0),
            inode,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        };
        let sockets = [make(1000, 1), make(2000, 2)];
        let new = HashSet::from([socket_key(&sockets[1])]);
        let proc_map = HashMap::new();
        let user_names = HashMap::new();
        let snap = UiSnapshot {
            sockets: &sockets,
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "ALL",
            proto_label: "ALL",
            sort_label: "DEFAULT",
            search_query: "",
            searching: false,
            show_inspector: false,
            selected_socket: None,
            refresh_error: None,
            addr_width: MIN_ADDR_WIDTH,
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &new,
            groups: None,
            selected_group: None,
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };

        let mut terminal = Terminal::new(TestBackend::new(100, 6)).unwrap();
        let mut state = TableState::default();
        terminal
            .draw(|frame| render_socket_table(frame, frame.area(), &snap, &mut state))
            .unwrap();

        let buf = terminal.backend().buffer();
        let row = |y: u16| -> String {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol().to_string())
                .collect()
        };
        // Rows start at y = 2, after the border and the column header.
        assert!(!row(2).contains('●'), "old socket marked: {:?}", row(2));
        assert!(row(3).contains('●'), "new socket not marked: {:?}", row(3));
        assert!(row(3).contains("127.0.0.1:2000"));
    }

    #[test]
    fn maps_clicks_to_rows() {
        // A table at (0, 3), 40 wide and 10 tall: border at y = 3, header at y = 4, rows at
        // y = 5..=11, bottom border at y = 12.
        let table = Rect::new(0, 3, 40, 10);
        assert_eq!(clicked_row(table, 0, 50, 10, 5), Some(0));
        assert_eq!(clicked_row(table, 0, 50, 10, 11), Some(6));
        // Scrolled down by 20 rows.
        assert_eq!(clicked_row(table, 20, 50, 10, 6), Some(21));
        // Border, column header, and outside the table.
        assert_eq!(clicked_row(table, 0, 50, 10, 3), None);
        assert_eq!(clicked_row(table, 0, 50, 10, 4), None);
        assert_eq!(clicked_row(table, 0, 50, 10, 12), None);
        assert_eq!(clicked_row(table, 0, 50, 0, 5), None);
        assert_eq!(clicked_row(table, 0, 50, 39, 5), None);
        // Empty space below the last of only three rows.
        assert_eq!(clicked_row(table, 0, 3, 10, 8), None);
    }

    #[test]
    fn renders_the_process_view_and_its_inspector() {
        use crate::groups::group_by_process;
        use ratatui::{Terminal, backend::TestBackend};

        let make = |port: u16, remote: &str, state: TcpState, inode: u64| SocketEntry {
            proto: "tcp",
            local_addr: format!("10.0.0.2:{port}").parse().unwrap(),
            remote_addr: remote.parse().unwrap(),
            state,
            uid: Some(1000),
            inode,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        };
        let sockets = [
            make(5000, "140.82.113.26:443", TcpState::Established, 1),
            make(5001, "140.82.113.26:443", TcpState::Established, 2),
            make(8080, "0.0.0.0:0", TcpState::Listen, 3),
            make(5002, "1.1.1.1:443", TcpState::Established, 9),
        ];
        let mut proc_map: InodeMap = HashMap::new();
        let firefox = ProcessInfo {
            pid: 3795,
            name: "firefox".to_string(),
            cmdline: Some("/usr/lib/firefox/firefox".to_string()),
        };
        for inode in 1..=3 {
            proc_map.insert(inode, vec![firefox.clone()]);
        }
        let groups = group_by_process(&sockets, &proc_map);
        let user_names = HashMap::from([(1000, "alice".to_string())]);
        let snap = UiSnapshot {
            sockets: &sockets,
            proc_map: &proc_map,
            user_names: &user_names,
            interval_ms: 1000,
            paused: false,
            filter_label: "ALL",
            proto_label: "ALL",
            sort_label: "DEFAULT",
            search_query: "",
            searching: false,
            show_inspector: true,
            selected_socket: None,
            refresh_error: None,
            addr_width: MIN_ADDR_WIDTH,
            hidden_owner_hint: None,
            as_root: false,
            new_sockets: &HashSet::new(),
            groups: Some(&groups),
            selected_group: groups.first(),
            owner_filter: None,
            no_color: false,
            notice: None,
            unix_view: false,
            services: None,
            show_help: false,
            show_traffic: true,
            peer_path: None,
            remote_width: MIN_ADDR_WIDTH,
            history: None,
            history_span: std::time::Duration::from_secs(60),
        };

        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        let mut state = TableState::default();
        state.select(Some(0));
        terminal
            .draw(|frame| {
                draw_ui(frame, &snap, &mut state);
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let text: String = (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
                    + "\n"
            })
            .collect();

        assert!(text.contains("processes: 2 | sockets: 4"), "{text}");
        assert!(text.contains("Processes"));
        assert!(text.contains("(no owner)"));
        assert!(text.contains("Enter its sockets"));
        // Inspector: the process, its user and command, counts, listener and busiest host.
        assert!(text.contains("Process Details"));
        assert!(text.contains("firefox (PID 3795)"));
        assert!(text.contains("alice (1000)"));
        assert!(text.contains("/usr/lib/firefox/firefox"));
        assert!(text.contains("TCP 3  UDP 0  |  LISTEN 1  ESTABLISHED 2"));
        assert!(text.contains("10.0.0.2:8080"));
        assert!(text.contains("140.82.113.26 ×2"));
    }

    #[test]
    fn process_table_drops_minor_columns_when_narrow() {
        use GroupColumn::*;
        assert_eq!(
            group_columns(120, false, false),
            [Sockets, Tcp, Udp, Listen, Established, Hosts]
        );
        // Each step drops columns exactly when the next width no longer fits.
        assert_eq!(
            group_columns(72, false, false),
            [Sockets, Tcp, Udp, Listen, Established, Hosts]
        );
        assert_eq!(
            group_columns(71, false, false),
            [Sockets, Listen, Established, Hosts]
        );
        assert_eq!(
            group_columns(62, false, false),
            [Sockets, Listen, Established, Hosts]
        );
        assert_eq!(
            group_columns(61, false, false),
            [Sockets, Listen, Established]
        );
        assert_eq!(
            group_columns(55, false, false),
            [Sockets, Listen, Established]
        );
        assert_eq!(group_columns(54, false, false), [Sockets]);
    }

    /// Header fields with the given drop ranks, for testing [`fit_header_fields`].
    fn fields(spec: &[(&str, Option<u8>)]) -> Vec<HeaderField> {
        spec.iter()
            .map(|(text, drop_rank)| HeaderField {
                text: text.to_string(),
                drop_rank: *drop_rank,
            })
            .collect()
    }

    #[test]
    fn header_fields_are_dropped_lowest_rank_first() {
        let spec = [
            ("shown: 40", None),
            ("filter: ALL", Some(4)),
            ("search: nginx", Some(5)),
            ("interval: 1000ms", Some(0)),
        ];
        // Each field takes its length plus 3 (`| ` and a space); 10 more for the rest of the line.
        let all = 10 + (9 + 3) + (11 + 3) + (13 + 3) + (16 + 3);
        assert_eq!(fit_header_fields(fields(&spec), 10, all).len(), 4);
        // The interval goes first, then the default filter, then the active search.
        assert_eq!(
            fit_header_fields(fields(&spec), 10, all - 1),
            ["shown: 40", "filter: ALL", "search: nginx"]
        );
        assert_eq!(
            fit_header_fields(fields(&spec), 10, all - 20),
            ["shown: 40", "search: nginx"]
        );
        // Fields that must stay are kept even when nothing fits.
        assert_eq!(fit_header_fields(fields(&spec), 10, 5), ["shown: 40"]);
    }

    #[test]
    fn narrow_header_keeps_live_on_screen() {
        use crate::groups::group_by_process;
        use ratatui::{Terminal, backend::TestBackend};

        let sockets = [SocketEntry {
            proto: "tcp",
            local_addr: "10.0.0.2:5000".parse().unwrap(),
            remote_addr: "1.1.1.1:443".parse().unwrap(),
            state: TcpState::Established,
            uid: Some(1000),
            inode: 1,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        }];
        let proc_map: InodeMap = HashMap::new();
        let groups = group_by_process(&sockets, &proc_map);
        let user_names = HashMap::new();
        let new = HashSet::new();
        for (grouped, width) in [(false, 80), (true, 80), (true, 116), (false, 60)] {
            let snap = UiSnapshot {
                sockets: &sockets,
                proc_map: &proc_map,
                user_names: &user_names,
                interval_ms: 1000,
                paused: false,
                filter_label: "ALL",
                proto_label: "ALL",
                sort_label: "DEFAULT",
                search_query: "",
                searching: false,
                show_inspector: false,
                selected_socket: None,
                refresh_error: None,
                addr_width: MIN_ADDR_WIDTH,
                hidden_owner_hint: None,
                as_root: false,
                new_sockets: &new,
                groups: grouped.then_some(groups.as_slice()),
                selected_group: None,
                owner_filter: None,
                no_color: false,
                notice: None,
                unix_view: false,
                services: None,
                show_help: false,
                show_traffic: true,
                peer_path: None,
                remote_width: MIN_ADDR_WIDTH,
                history: None,
                history_span: std::time::Duration::from_secs(60),
            };
            let mut terminal = Terminal::new(TestBackend::new(width, 3)).unwrap();
            terminal
                .draw(|frame| render_header(frame, frame.area(), &snap))
                .unwrap();
            let buf = terminal.backend().buffer();
            let line: String = (0..width)
                .map(|x| buf[(x, 1)].symbol().to_string())
                .collect();
            assert!(line.contains("| LIVE"), "width {width}: {line}");
            assert!(!line.contains("interval"), "width {width}: {line}");
        }
    }

    #[test]
    fn no_color_draws_without_colour_and_keeps_the_selection_visible() {
        use ratatui::{Terminal, backend::TestBackend};

        let sock = SocketEntry {
            proto: "tcp",
            local_addr: "192.168.1.42:51514".parse().unwrap(),
            remote_addr: "10.0.0.15:443".parse().unwrap(),
            state: TcpState::Established,
            uid: Some(1000),
            inode: 4242,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        };
        let proc_map = HashMap::new();
        let user_names = HashMap::new();
        let new_sockets = HashSet::new();

        let draw = |no_color: bool| {
            let snap = UiSnapshot {
                sockets: std::slice::from_ref(&sock),
                proc_map: &proc_map,
                user_names: &user_names,
                interval_ms: 1000,
                paused: false,
                filter_label: "ALL",
                proto_label: "ALL",
                sort_label: "DEFAULT",
                search_query: "",
                searching: false,
                show_inspector: false,
                selected_socket: Some(&sock),
                refresh_error: None,
                addr_width: MIN_ADDR_WIDTH,
                hidden_owner_hint: None,
                as_root: false,
                new_sockets: &new_sockets,
                groups: None,
                selected_group: None,
                owner_filter: None,
                no_color,
                notice: Some("copied 10.0.0.15:443"),
                unix_view: false,
                services: None,
                show_help: false,
                show_traffic: true,
                peer_path: None,
                remote_width: MIN_ADDR_WIDTH,
                history: None,
                history_span: std::time::Duration::from_secs(60),
            };
            let mut terminal = Terminal::new(TestBackend::new(120, 16)).unwrap();
            let mut table_state = TableState::default();
            table_state.select(Some(0));
            terminal
                .draw(|frame| {
                    draw_ui(frame, &snap, &mut table_state);
                })
                .unwrap();
            terminal.backend().buffer().clone()
        };

        let coloured = draw(false);
        assert!(
            coloured
                .content
                .iter()
                .any(|c| c.fg != Color::Reset || c.bg != Color::Reset)
        );

        let plain = draw(true);
        assert!(
            plain
                .content
                .iter()
                .all(|c| c.fg == Color::Reset && c.bg == Color::Reset)
        );
        // The selected row is reversed instead of drawn on a grey background.
        assert!(
            plain
                .content
                .iter()
                .any(|c| c.modifier.contains(Modifier::REVERSED))
        );
        // The copy notice shows in the header.
        let header: String = (0..plain.area.width)
            .map(|x| plain[(x, 1)].symbol().to_string())
            .collect();
        assert!(header.contains("LIVE | copied 10.0.0.15:443"), "{header}");
    }

    #[test]
    fn unix_view_shows_type_path_and_unix_process_columns() {
        use ratatui::{Terminal, backend::TestBackend};

        let sock = crate::net_sockets::parse_unix_line(
            "0000000000000000: 00000002 00000000 00010000 0001 01 20112 /run/user/1000/bus",
        )
        .unwrap();
        let mut proc_map = HashMap::new();
        proc_map.insert(
            20112,
            vec![ProcessInfo {
                pid: 900,
                name: "dbus-broker".to_string(),
                cmdline: None,
            }],
        );
        let user_names = HashMap::new();
        let new_sockets = HashSet::new();
        let groups = crate::groups::group_by_process(std::slice::from_ref(&sock), &proc_map);

        let render = |grouped: bool| {
            let snap = UiSnapshot {
                sockets: std::slice::from_ref(&sock),
                proc_map: &proc_map,
                user_names: &user_names,
                interval_ms: 1000,
                paused: false,
                filter_label: "ALL",
                proto_label: "UNIX",
                sort_label: "DEFAULT",
                search_query: "",
                searching: false,
                show_inspector: true,
                selected_socket: (!grouped).then_some(&sock),
                refresh_error: None,
                addr_width: MIN_ADDR_WIDTH,
                hidden_owner_hint: None,
                as_root: false,
                new_sockets: &new_sockets,
                groups: grouped.then_some(groups.as_slice()),
                selected_group: grouped.then(|| &groups[0]),
                owner_filter: None,
                no_color: false,
                notice: None,
                unix_view: true,
                services: None,
                show_help: false,
                show_traffic: true,
                peer_path: None,
                remote_width: MIN_ADDR_WIDTH,
                history: None,
                history_span: std::time::Duration::from_secs(60),
            };
            let mut terminal = Terminal::new(TestBackend::new(110, 20)).unwrap();
            let mut table_state = TableState::default();
            table_state.select(Some(0));
            terminal
                .draw(|frame| {
                    draw_ui(frame, &snap, &mut table_state);
                })
                .unwrap();
            let buf = terminal.backend().buffer().clone();
            (0..buf.area.height)
                .map(|y| {
                    (0..buf.area.width)
                        .map(|x| buf[(x, y)].symbol().to_string())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let sockets = render(false);
        assert!(sockets.contains("Unix sockets"), "{sockets}");
        assert!(sockets.contains("TYPE"));
        assert!(sockets.contains("PATH"));
        assert!(!sockets.contains("REMOTE"));
        assert!(sockets.contains("stream"));
        assert!(sockets.contains("/run/user/1000/bus"));
        assert!(sockets.contains("Type / State: unix stream  |  LISTEN"));
        assert!(sockets.contains("Path:    /run/user/1000/bus"));

        let processes = render(true);
        assert!(processes.contains("CONNECTED"), "{processes}");
        assert!(!processes.contains("TCP"));
        assert!(processes.contains("Sockets: 1  |  LISTEN 1  CONNECTED 0"));
        assert!(processes.contains("Listening: /run/user/1000/bus"));
    }

    #[test]
    fn formats_speeds_compactly() {
        assert_eq!(compact_rate(0.0), "0B");
        assert_eq!(compact_rate(512.0), "512B");
        assert_eq!(compact_rate(1_000.0), "1.0K");
        assert_eq!(compact_rate(9_728.0), "9.5K");
        assert_eq!(compact_rate(40_960.0), "40K");
        assert_eq!(compact_rate(1_258_291.0), "1.2M");
        assert_eq!(compact_rate(1_073_741_824.0), "1.0G");
        assert_eq!(traffic_cell_text(None), "");
        assert_eq!(traffic_cell_text(Some(Rate { down: 0.2, up: 0.0 })), "");
        assert_eq!(
            traffic_cell_text(Some(Rate {
                down: 1_258_291.0,
                up: 40_960.0
            })),
            "↓1.2M ↑ 40K"
        );
        for rate in [999.4, 1_023.9, 99_999.0, 1e12] {
            let text = traffic_cell_text(Some(Rate {
                down: rate,
                up: rate,
            }));
            assert_eq!(
                Span::raw(text.as_str()).width(),
                TRAFFIC_WIDTH as usize,
                "{text}"
            );
        }
        assert_eq!(format_total(5_000_000.0), "4.8 MiB");
        assert_eq!(format_total(512.0), "512 B");
    }

    #[test]
    fn traffic_column_never_squeezes_addresses() {
        use SocketColumn::*;
        // Wide enough: TRAFFIC sits between the addresses and PID, addresses at full width.
        let wide = socket_layout(124, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, true);
        assert_eq!(
            wide.columns,
            [Mark, Proto, State, Local, Remote, Traffic, Pid, Process]
        );
        assert_eq!(wide.addr_width, MIN_ADDR_WIDTH as u16);
        // Long IPv6 addresses need the room: TRAFFIC goes first, the addresses keep it.
        let ipv6 = socket_layout(124, 39, 39, false, true);
        assert!(!ipv6.columns.contains(&Traffic));
        assert_eq!(
            ipv6.addr_width,
            socket_layout(124, 39, 39, false, false).addr_width
        );
        // Narrow: the same layouts as without traffic.
        assert_eq!(
            socket_layout(90, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, true).columns,
            socket_layout(90, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, false).columns
        );
        // Hidden with `t`, and never in the Unix view.
        assert!(
            !socket_layout(200, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, false)
                .columns
                .contains(&Traffic)
        );
        assert!(
            !socket_layout(200, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, true, true)
                .columns
                .contains(&Traffic)
        );
        // Process view: TRAFFIC is dropped before any count.
        assert_eq!(
            group_columns(124, false, true).last(),
            Some(&GroupColumn::Traffic)
        );
        assert_eq!(
            group_columns(72, false, true),
            group_columns(72, false, false)
        );
        assert!(!group_columns(200, true, true).contains(&GroupColumn::Traffic));
    }

    #[test]
    fn host_names_keep_their_end_and_graphs_scale_to_the_peak() {
        assert_eq!(
            keep_end("lb-140-82-112-25.github.com:https", 20),
            "…25.github.com:https"
        );
        assert_eq!(keep_end("short.example:443", 20), "short.example:443");
        assert_eq!(Span::raw(keep_end("x".repeat(50).as_str(), 22)).width(), 22);

        assert_eq!(spark(0.0, 1000.0), '▁');
        assert_eq!(spark(1000.0, 1000.0), '█');
        assert_eq!(spark(10.0, 1000.0), '▂');
        let history: VecDeque<Rate> = [0.0, 500.0, 1000.0]
            .into_iter()
            .map(|down| Rate { down, up: 0.0 })
            .collect();
        let lines = history_lines(&history, std::time::Duration::from_secs(60));
        let text: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
        assert_eq!(text[0], "History: ↓ ▁▅█  peak 1000 B/s");
        assert_eq!(text[1], "         ↑ ▁▁▁  peak 0 B/s");
        assert!(text[2].contains("last 1 min"));
        // Nothing moved: no graph at all.
        let idle: VecDeque<Rate> = [Rate::default(); 3].into_iter().collect();
        assert!(history_lines(&idle, std::time::Duration::from_secs(60)).is_empty());
    }

    #[test]
    fn host_names_widen_remote_without_pushing_out_columns() {
        use SocketColumn::*;
        // 124 columns, IP addresses 22 wide, host names wanting 46: REMOTE grows into the
        // spare room, LOCAL stays put, and TRAFFIC keeps its place.
        let l = socket_layout(124, MIN_ADDR_WIDTH, 46, false, true);
        assert!(l.columns.contains(&Traffic));
        assert_eq!(l.addr_width, MIN_ADDR_WIDTH as u16);
        assert!(
            l.remote_width > l.addr_width && l.remote_width <= 46,
            "{}",
            l.remote_width
        );
        let used: u16 = l
            .columns
            .iter()
            .filter(|c| **c != Process)
            .map(|c| l.width(*c))
            .sum();
        assert!(124 - 4 - (l.columns.len() as u16 - 1) - used >= PROCESS_NAME_WIDTH);
        // Without host names both address columns match.
        let plain = socket_layout(124, MIN_ADDR_WIDTH, MIN_ADDR_WIDTH, false, true);
        assert_eq!(plain.remote_width, plain.addr_width);
        // Wide terminal: the whole name fits.
        assert_eq!(
            socket_layout(200, MIN_ADDR_WIDTH, 46, false, true).remote_width,
            46
        );
    }
}
