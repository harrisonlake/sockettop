//! Terminal user interface rendering for `socktop` using `ratatui`.
//!
//! Keeps drawing logic separate from `/proc` parsing and event handling so layout
//! changes stay isolated in one place.

use std::collections::{HashMap, HashSet};

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};

use crate::net_sockets::{
    MIN_ADDR_WIDTH, SocketEntry, SocketKey, TcpState, display_state_for_proto, format_socket_addr,
    socket_key,
};
use crate::proc_map::{InodeMap, owner_label, primary_owner};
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
    /// Width wanted for the LOCAL and REMOTE columns; [`fit_address_width`] caps it to the terminal.
    pub addr_width: usize,
    /// Number of sockets whose owner is hidden, while the brief launch hint is showing; `None`
    /// once it has expired or when nothing is hidden.
    pub hidden_owner_hint: Option<usize>,
    /// `true` when running as root, so the inspector does not suggest `sudo`.
    pub as_root: bool,
    /// Connections opened in the last few seconds, marked with a dot and shown in bold.
    pub new_sockets: &'a HashSet<SocketKey>,
}

/// Returns cell styling for a socket state, distinguishing UDP `UNCONN` from TCP states.
fn state_style(proto: &str, state: &TcpState) -> Style {
    // Muted cyan distinguishes connectionless UDP sockets from TCP connection states.
    if matches!(proto, "udp" | "udp6") && *state == TcpState::Close {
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

/// Renders the header summary, scrollable socket table, optional inspector, and keybind footer.
///
/// Returns how many table rows fit on screen, which the event loop uses as the page size for
/// `PgUp` / `PgDn`.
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

pub fn draw_ui(
    frame: &mut Frame,
    snap: &UiSnapshot<'_>,
    table_state: &mut TableState,
) -> TableLayout {
    // Wrap the key hints first: on narrow terminals the footer grows instead of cutting them off.
    let hints = if snap.searching {
        SEARCH_HINTS
    } else {
        NORMAL_HINTS
    };
    let footer_lines = wrap_hints(hints, frame.area().width.saturating_sub(2) as usize);
    let footer_height = footer_lines.len() as u16 + 2;

    // Reserve a fixed 3-row header and a footer sized to its hints, with a flexible body between.
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(footer_height),
        ])
        .split(frame.area());

    render_header(frame, outer[0], snap);

    let table_area = if snap.show_inspector {
        // Size the inspector to its content (plus borders), but never more than half the body.
        let lines = inspector_lines(snap);
        let max_height = outer[1].height / 2;
        let inspector_height = (lines.len() as u16 + 2).min(max_height);
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(0), Constraint::Length(inspector_height)])
            .split(outer[1]);

        render_inspector(frame, body[1], lines);
        body[0]
    } else {
        outer[1]
    };
    render_socket_table(frame, table_area, snap, table_state);

    render_footer(frame, outer[2], footer_lines);

    TableLayout {
        // Two border rows and the column header row are not socket rows.
        page_rows: usize::from(table_area.height.saturating_sub(3)).max(1),
        area: table_area,
    }
}

/// Maximum number of additional owners listed in the inspector before collapsing to a count.
const MAX_LISTED_OWNERS: usize = 4;

/// Formats a byte count from the kernel socket queues.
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
    let label = |text: &'a str| Span::styled(text, Style::default().fg(Color::Yellow));

    let Some(sock) = snap.selected_socket else {
        return vec![Line::from("No socket selected.")];
    };

    // Show the normalized display address, and the exact kernel form only when it differs
    // (for example IPv4-mapped IPv6 such as `[::ffff:10.0.0.1]:443`).
    let endpoint = |addr| {
        let display = format_socket_addr(addr);
        let exact = addr.to_string();
        if display == exact {
            display
        } else {
            format!("{display}  (exact: {exact})")
        }
    };

    let mut lines = vec![
        Line::from(vec![
            label("Proto / State: "),
            Span::raw(format!(
                "{}  |  {}",
                sock.proto,
                display_state_for_proto(sock.proto, sock.state)
            )),
            label("    User: "),
            Span::raw(format_user(snap.user_names, sock.uid)),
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
        ]),
        Line::from(vec![
            label("Queues:  "),
            Span::raw(format!(
                "send {}  |  receive {}",
                format_bytes(sock.tx_queue),
                format_bytes(sock.rx_queue)
            )),
        ]),
    ];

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
        return lines;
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

    lines
}

/// Renders the `[i]` inspector pane from lines built by [`inspector_lines`].
fn render_inspector(frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>) {
    let inspector = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Socket Details [i]"),
    );
    frame.render_widget(inspector, area);
}

/// Draws the top bar with visible socket count, active filters, cadence, and live/paused badge.
fn render_header(frame: &mut Frame, area: Rect, snap: &UiSnapshot<'_>) {
    // Show a trailing cursor block while typing a search query, or "-" when idle and empty.
    let search_display = if snap.searching {
        format!("{}_", snap.search_query)
    } else if snap.search_query.is_empty() {
        "-".to_string()
    } else {
        snap.search_query.to_string()
    };

    let mut spans = vec![
        Span::styled(
            " socktop ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "| shown: {} | filter: {} | proto: {} | sort: {} | search: {} | interval: {}ms | ",
            snap.sockets.len(),
            snap.filter_label,
            snap.proto_label,
            snap.sort_label,
            search_display,
            snap.interval_ms
        )),
    ];

    if snap.paused {
        spans.push(Span::styled(
            "PAUSED",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled("LIVE", Style::default().fg(Color::Green)));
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

/// Fixed widths of the table's other columns. The first holds the `●` marking new connections.
const NEW_MARK_WIDTH: u16 = 1;
const PROTO_WIDTH: u16 = 7;
const STATE_WIDTH: u16 = 13;
const PID_WIDTH: u16 = 9;
const PROCESS_MIN_WIDTH: u16 = 12;

/// Everything in a table row except the two address columns: borders (2), the `▸ ` selection
/// marker (2), one space between each of the seven columns (6), and the other columns.
const NON_ADDRESS_WIDTH: u16 =
    2 + 2 + 6 + NEW_MARK_WIDTH + PROTO_WIDTH + STATE_WIDTH + PID_WIDTH + PROCESS_MIN_WIDTH;

/// Caps the wanted address column width so both address columns fit in a table `table_width`
/// wide without squeezing the PROCESS column below its minimum.
///
/// Never goes below [`MIN_ADDR_WIDTH`]: on a terminal too narrow even for that, addresses are cut
/// off as before rather than the layout falling apart.
fn fit_address_width(wanted: usize, table_width: u16) -> u16 {
    let room_each = table_width.saturating_sub(NON_ADDRESS_WIDTH) / 2;
    let wanted = u16::try_from(wanted).unwrap_or(u16::MAX);
    wanted.min(room_each).max(MIN_ADDR_WIDTH as u16)
}

/// Draws the stateful socket table with selection highlighting and scroll tracking.
fn render_socket_table(
    frame: &mut Frame,
    area: Rect,
    snap: &UiSnapshot<'_>,
    table_state: &mut TableState,
) {
    let header_cells = ["", "PROTO", "STATE", "LOCAL", "REMOTE", "PID", "PROCESS"]
        .into_iter()
        .map(|h| {
            Cell::from(h).style(
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        });
    let header = Row::new(header_cells).height(1);

    let rows = snap.sockets.iter().map(|sock| {
        // Sockets held by the kernel (such as TIME-WAIT) or restricted PIDs may have no match.
        let pid_str =
            primary_owner(snap.proc_map, sock.inode).map_or("-".to_string(), |p| p.pid.to_string());
        let proc_name = owner_label(snap.proc_map, sock.inode).unwrap_or_else(|| "-".to_string());

        // Mark connections opened in the last few seconds; their whole row is bold.
        let (mark, row_style) = if snap.new_sockets.contains(&socket_key(sock)) {
            (
                Cell::from("●").style(Style::default().fg(Color::Green)),
                Style::default().add_modifier(Modifier::BOLD),
            )
        } else {
            (Cell::from(""), Style::default())
        };

        Row::new(vec![
            mark,
            Cell::from(sock.proto),
            Cell::from(display_state_for_proto(sock.proto, sock.state))
                .style(state_style(sock.proto, &sock.state)),
            Cell::from(format_socket_addr(sock.local_addr)),
            Cell::from(format_socket_addr(sock.remote_addr)),
            Cell::from(pid_str),
            Cell::from(proc_name),
        ])
        .style(row_style)
    });

    let addr_width = fit_address_width(snap.addr_width, area.width);
    let widths = [
        Constraint::Length(NEW_MARK_WIDTH),
        Constraint::Length(PROTO_WIDTH),
        Constraint::Length(STATE_WIDTH),
        Constraint::Length(addr_width),
        Constraint::Length(addr_width),
        Constraint::Length(PID_WIDTH),
        Constraint::Min(PROCESS_MIN_WIDTH),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title("Sockets"))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, table_state);
}

/// Key hints shown in normal mode. Each arrow is paired with its letter (`↑` with `k`, `↓` with
/// `j`); `Ctrl+C` also quits but is left out to save space.
const NORMAL_HINTS: &[&str] = &[
    "[↑k ↓j] move",
    "[PgUp/PgDn g/G] page",
    "[/] search",
    "[f] filter",
    "[p] proto",
    "[s] sort",
    "[i] inspect",
    "[space] pause",
    "[q] quit",
];

/// Key hints shown while typing a search query.
const SEARCH_HINTS: &[&str] = &[
    "[type] query",
    "[Bksp] delete",
    "[Enter] apply",
    "[Esc] clear",
];

/// Packs key hints into as few lines as fit in `width` columns, never splitting a single hint.
fn wrap_hints(hints: &[&str], width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_width = 0;

    for hint in hints {
        let hint_width = hint.chars().count();
        // Lines start with one space of padding; hints on the same line are two spaces apart.
        let separator = if current.is_empty() { 1 } else { 2 };
        if !current.is_empty() && current_width + separator + hint_width > width {
            lines.push(std::mem::take(&mut current));
            current_width = 0;
        }
        let separator = if current.is_empty() { " " } else { "  " };
        current.push_str(separator);
        current.push_str(hint);
        current_width += separator.len() + hint_width;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Draws the context-sensitive key hints already wrapped to the footer's width.
fn render_footer(frame: &mut Frame, area: Rect, lines: Vec<String>) {
    let lines: Vec<Line> = lines.into_iter().map(Line::from).collect();
    let footer = Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Keys"));
    frame.render_widget(footer, area);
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
            uid: 1000,
            inode: 98765,
            tx_queue: 2048,
            rx_queue: 12,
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
        };

        // Render into a wide-enough in-memory buffer so addresses and labels do not clip.
        let backend = TestBackend::new(120, 12);
        let mut terminal = Terminal::new(backend).unwrap();

        terminal
            .draw(|frame| {
                render_inspector(frame, frame.area(), inspector_lines(&snap));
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
    fn wraps_key_hints_without_splitting_them() {
        // Wide terminal: everything on one line.
        let wide = wrap_hints(NORMAL_HINTS, 200);
        assert_eq!(wide.len(), 1);
        assert!(wide[0].contains("[q] quit"));

        // Narrow terminal: several lines, none wider than the limit, every hint intact.
        let narrow = wrap_hints(NORMAL_HINTS, 40);
        assert!(narrow.len() > 1);
        for line in &narrow {
            assert!(line.chars().count() <= 40, "line too wide: {line:?}");
        }
        let joined = narrow.join("  ");
        for hint in NORMAL_HINTS {
            assert!(joined.contains(hint), "hint split or missing: {hint}");
        }
    }

    #[test]
    fn address_columns_fit_the_terminal() {
        use crate::net_sockets::MAX_ADDR_WIDTH;

        // Wide terminal: the full wanted width.
        assert_eq!(fit_address_width(30, 200), 30);
        assert_eq!(
            fit_address_width(MAX_ADDR_WIDTH, 200),
            MAX_ADDR_WIDTH as u16
        );

        // 120 columns leaves (120 - 52) / 2 = 34 per address column.
        assert_eq!(fit_address_width(MAX_ADDR_WIDTH, 120), 34);
        assert_eq!(fit_address_width(30, 120), 30);

        // Too narrow even for IPv4: fall back to the original 22.
        assert_eq!(fit_address_width(MAX_ADDR_WIDTH, 60), MIN_ADDR_WIDTH as u16);
        assert_eq!(fit_address_width(MIN_ADDR_WIDTH, 0), MIN_ADDR_WIDTH as u16);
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
            uid: 1000,
            inode: 7,
            tx_queue: 0,
            rx_queue: 0,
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
            uid: 0,
            inode,
            tx_queue: 0,
            rx_queue: 0,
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
}
