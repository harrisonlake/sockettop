//! The interactive view's state and what each key, click and refresh does to it.
//!
//! `main.rs` owns the terminal; [`App`] owns everything shown in it. Each step of the event loop
//! is one method here, so the loop itself is a few lines and the key handling can be tested
//! without a terminal.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Frame;
use ratatui::widgets::TableState;

use crate::groups::ProcessGroup;
use crate::net_sockets::{SocketEntry, address_column_width_named};
use crate::proc_map::{InodeMap, count_hidden_owners};
use crate::ui::{TableLayout, UiSnapshot, clicked_row, draw_ui};
use crate::{
    HISTORY_LEN, HOST_NAME_POLL, MOUSE_SCROLL_ROWS, NOTICE_DURATION, NewSockets, ProtoFilter,
    Reselect, TrafficHistory, ViewOptions, apply_reselect, clipboard, copy_target, diag,
    fill_hosts, hidden_owner_hint, host_column_width, load_snapshot, move_selection,
    no_color_requested, owner_filter_label, owner_key, rebuild_view, resolve, services, users,
};

/// What the event loop should do after a key.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    /// Keep going.
    Continue,
    /// Leave the interactive view.
    Quit,
    /// Write these bytes to the terminal (the clipboard escape sequence for `y` / `Y`).
    WriteToTerminal(String),
}

/// Everything the interactive view shows, and the settings that shape it.
pub struct App {
    interval: Duration,
    view: ViewOptions,
    /// Turns each refresh's TCP byte counters into speeds.
    meter: diag::TrafficMeter,
    /// The latest snapshot: every socket, and which process owns each.
    all_sockets: Vec<SocketEntry>,
    proc_map: InodeMap,
    /// Host name lookups, started only once host names are turned on (`r`, `--resolve`).
    resolver: Option<resolve::Resolver>,
    /// Recent speeds for the inspector's graph.
    history: TrafficHistory,
    /// Loaded once: local accounts rarely change while sockettop is open.
    user_names: std::collections::HashMap<u32, String>,
    /// Sockets that opened since launch, highlighted for a few seconds.
    new_sockets: NewSockets,
    /// The rows on screen: sockets, or one row per process in the `P` view.
    visible_sockets: Vec<SocketEntry>,
    visible_groups: Vec<ProcessGroup>,
    table_state: TableState,
    /// Table rows visible on screen, reported by each draw; the step size for `PgUp` / `PgDn`.
    table_layout: TableLayout,
    /// Header label for the process the socket list is narrowed to after `Enter`.
    owner_label: Option<String>,
    searching: bool,
    paused: bool,
    show_inspector: bool,
    /// The `?` key list, drawn over the table; any key closes it.
    show_help: bool,
    /// Message from the most recent failed refresh; cleared by the next successful one.
    refresh_error: Option<String>,
    /// Header message after `y`, `Y` or `r`, with when it was set; gone after `NOTICE_DURATION`.
    notice: Option<(String, Instant)>,
    /// Address column width: only ever grows, so columns don't jump sideways each refresh as
    /// connections open and close. Measured over all sockets, so filtering doesn't change it.
    addr_width: usize,
    /// REMOTE's width with host names: also only grows, until host names are turned off.
    remote_width: usize,
    last_tick: Instant,
    /// For the brief hidden-owners hint and the inspector's explanation of `-` rows.
    launched: Instant,
    as_root: bool,
    no_color: bool,
}

impl App {
    /// Loads the first snapshot. A failure here is fatal: with no snapshot there is nothing to
    /// show. Later refreshes that fail keep the last good one.
    pub fn new(interval: Duration, view: ViewOptions) -> io::Result<Self> {
        let mut meter = diag::TrafficMeter::default();
        let (sockets, proc_map) = load_snapshot(&mut meter)?;
        let user_names = users::load_user_names(Path::new("/etc/passwd"));
        Ok(Self::with_snapshot(
            interval, view, meter, sockets, proc_map, user_names,
        ))
    }

    /// Starts from a given snapshot, as [`App::new`] does after loading one.
    fn with_snapshot(
        interval: Duration,
        view: ViewOptions,
        meter: diag::TrafficMeter,
        mut all_sockets: Vec<SocketEntry>,
        proc_map: InodeMap,
        user_names: std::collections::HashMap<u32, String>,
    ) -> Self {
        let mut resolver = view.resolve.then(resolve::Resolver::new);
        fill_hosts(&mut all_sockets, resolver.as_mut());
        let addr_width = address_column_width_named(&all_sockets, names(&view));
        let mut app = Self {
            interval,
            meter,
            new_sockets: NewSockets::new(&all_sockets),
            all_sockets,
            proc_map,
            resolver,
            history: TrafficHistory::default(),
            user_names,
            visible_sockets: Vec::new(),
            visible_groups: Vec::new(),
            table_state: TableState::default(),
            table_layout: TableLayout::default(),
            owner_label: None,
            searching: false,
            paused: false,
            show_inspector: false,
            show_help: false,
            refresh_error: None,
            notice: None,
            addr_width,
            remote_width: addr_width,
            last_tick: Instant::now(),
            launched: Instant::now(),
            as_root: users::running_as_root(),
            no_color: view.no_color || no_color_requested(),
            view,
        };
        app.rebuild();
        app
    }

    /// Rebuilds the rows on screen from the latest snapshot and the current filters.
    fn rebuild(&mut self) {
        rebuild_view(
            &self.all_sockets,
            &self.proc_map,
            &self.view,
            &mut self.visible_sockets,
            &mut self.visible_groups,
            &mut self.table_state,
        );
    }

    /// Rows in the current view, for moving the cursor.
    fn row_count(&self) -> usize {
        if self.view.grouped {
            self.visible_groups.len()
        } else {
            self.visible_sockets.len()
        }
    }

    /// The selected socket or process, whichever view is showing.
    fn selection(&self) -> (Option<&SocketEntry>, Option<&ProcessGroup>) {
        let selected = self.table_state.selected();
        if self.view.grouped {
            (None, selected.and_then(|idx| self.visible_groups.get(idx)))
        } else {
            (selected.and_then(|idx| self.visible_sockets.get(idx)), None)
        }
    }

    /// Draws one frame.
    pub fn draw(&mut self, frame: &mut Frame) {
        if self
            .notice
            .as_ref()
            .is_some_and(|(_, set)| set.elapsed() >= NOTICE_DURATION)
        {
            self.notice = None;
        }
        let names = names(&self.view);
        self.remote_width = if self.view.resolve {
            self.remote_width
                .max(self.addr_width)
                .max(host_column_width(&self.all_sockets, names))
        } else {
            self.addr_width
        };
        let highlighted = self.new_sockets.highlighted(Instant::now());
        let selected = self.table_state.selected();
        let (selected_socket, selected_group) = if self.view.grouped {
            (None, selected.and_then(|idx| self.visible_groups.get(idx)))
        } else {
            (selected.and_then(|idx| self.visible_sockets.get(idx)), None)
        };
        let view = &self.view;
        let snap = UiSnapshot {
            sockets: &self.visible_sockets,
            proc_map: &self.proc_map,
            user_names: &self.user_names,
            interval_ms: self.interval.as_millis() as u64,
            paused: self.paused,
            filter_label: view.state_filter.label_for(view.proto_filter),
            proto_label: view.proto_filter.label(),
            sort_label: if view.grouped {
                view.group_sort.label()
            } else {
                view.sort_mode.label()
            },
            search_query: &view.search_query,
            searching: self.searching,
            show_inspector: self.show_inspector,
            selected_socket,
            refresh_error: self.refresh_error.as_deref(),
            addr_width: self.addr_width,
            // Counted over every TCP and UDP socket, not just the filtered rows.
            hidden_owner_hint: hidden_owner_hint(
                count_hidden_owners(
                    &self.proc_map,
                    self.all_sockets
                        .iter()
                        .filter(|s| s.unix.is_none())
                        .map(|s| s.inode),
                ),
                self.launched.elapsed(),
                self.as_root,
            ),
            as_root: self.as_root,
            new_sockets: &highlighted,
            groups: view.grouped.then_some(self.visible_groups.as_slice()),
            selected_group,
            owner_filter: self.owner_label.as_deref(),
            no_color: self.no_color,
            notice: self.notice.as_ref().map(|(text, _)| text.as_str()),
            unix_view: view.proto_filter == ProtoFilter::Unix,
            services: names,
            show_help: self.show_help,
            show_traffic: !view.hide_traffic,
            history: match (selected_socket, selected_group) {
                (Some(sock), _) => self.history.sockets.get(&sock.inode),
                (None, Some(group)) => self.history.groups.get(&group.key()),
                _ => None,
            },
            history_span: self.interval * HISTORY_LEN as u32,
            remote_width: self.remote_width,
            peer_path: selected_socket
                .and_then(|sock| sock.unix.as_ref()?.peer)
                .and_then(|peer| self.all_sockets.iter().find(|s| s.inode == peer))
                .and_then(|peer| peer.unix.as_ref()?.path.as_deref()),
        };
        self.table_layout = draw_ui(frame, &snap, &mut self.table_state);
    }

    /// How long to wait for input before the next refresh, notice expiry or host name check.
    pub fn poll_timeout(&self) -> Duration {
        let mut timeout = self.interval.saturating_sub(self.last_tick.elapsed());
        // Wake up in time to take a notice down, even with a long refresh interval.
        if let Some((_, set)) = &self.notice {
            timeout = timeout.min(NOTICE_DURATION.saturating_sub(set.elapsed()));
        }
        // Check back soon for host names still being looked up.
        if self.view.resolve
            && self
                .resolver
                .as_ref()
                .is_some_and(resolve::Resolver::waiting)
        {
            timeout = timeout.min(HOST_NAME_POLL);
        }
        timeout
    }

    /// Shows host names as their lookups come back.
    pub fn collect_host_names(&mut self) {
        if self.view.resolve
            && let Some(resolver) = self.resolver.as_mut()
            && resolver.collect()
        {
            fill_hosts(&mut self.all_sockets, Some(resolver));
            self.rebuild();
        }
    }

    /// The scroll wheel moves the selection; a left click selects the row under the pointer.
    /// A click closes the help overlay instead of selecting the row underneath it.
    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        let rows = self.row_count();
        if self.show_help {
            if let MouseEventKind::Down(_) = mouse.kind {
                self.show_help = false;
            }
            return;
        }
        match mouse.kind {
            MouseEventKind::ScrollDown => {
                move_selection(&mut self.table_state, rows, MOUSE_SCROLL_ROWS);
            }
            MouseEventKind::ScrollUp => {
                move_selection(&mut self.table_state, rows, -MOUSE_SCROLL_ROWS);
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(index) = clicked_row(
                    self.table_layout.area,
                    self.table_state.offset(),
                    rows,
                    mouse.column,
                    mouse.row,
                ) {
                    self.table_state.select(Some(index));
                }
            }
            _ => {}
        }
    }

    /// Handles one key press.
    pub fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        if self.show_help {
            // Any key closes the help overlay, and does nothing else.
            self.show_help = false;
            return KeyOutcome::Continue;
        }
        if self.searching {
            self.search_key(key);
            return KeyOutcome::Continue;
        }

        // Set by any key that changes filters, search, or sort so rows are rebuilt once below.
        let mut view_changed = false;
        // Where the cursor goes after switching between the socket and process views.
        let mut reselect: Option<Reselect> = None;
        let rows = self.row_count();
        let unix = self.view.proto_filter == ProtoFilter::Unix;
        match key.code {
            KeyCode::Char('q') => return KeyOutcome::Quit,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return KeyOutcome::Quit;
            }
            KeyCode::Char('/') => self.searching = true,
            KeyCode::Esc if !self.view.search_query.is_empty() => {
                self.view.search_query.clear();
                view_changed = true;
            }
            // After `Enter` on a process, `Esc` goes back to all sockets.
            KeyCode::Esc if self.view.owner_filter.is_some() => {
                self.view.owner_filter = None;
                self.owner_label = None;
                view_changed = true;
            }
            // `P` switches between one row per socket and one row per process.
            KeyCode::Char('P') => {
                if self.view.grouped {
                    let key = self.selection().1.map(ProcessGroup::key);
                    self.view.grouped = false;
                    reselect = Some(key.map_or(Reselect::First, Reselect::FirstOwnedBy));
                } else {
                    // Open the process view on the selected socket's process.
                    let key = self
                        .selection()
                        .0
                        .map(|entry| owner_key(&self.proc_map, entry));
                    self.view.grouped = true;
                    self.view.owner_filter = None;
                    self.owner_label = None;
                    reselect = key.map(Reselect::Group);
                }
                self.table_state.select(None);
                view_changed = true;
            }
            // `Enter` on a process lists just its sockets.
            KeyCode::Enter if self.view.grouped => {
                if let Some(group) = self.selection().1 {
                    let (key, label) = (group.key(), owner_filter_label(group));
                    self.view.owner_filter = Some(key);
                    self.owner_label = Some(label);
                    self.view.grouped = false;
                    reselect = Some(Reselect::First);
                    self.table_state.select(None);
                    view_changed = true;
                }
            }
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('f') => {
                self.view.state_filter = self
                    .view
                    .state_filter
                    .next_for_proto(self.view.proto_filter);
                view_changed = true;
            }
            KeyCode::Char('p') => {
                let view = &mut self.view;
                view.proto_filter = view.proto_filter.next();
                let unix = view.proto_filter == ProtoFilter::Unix;
                view.state_filter = view.state_filter.sanitize_for_proto(view.proto_filter);
                view.sort_mode = view.sort_mode.sanitize(unix);
                view.group_sort = view.group_sort.sanitize(unix);
                view_changed = true;
            }
            // `s` sorts the socket view, or the process view in its own orders.
            KeyCode::Char('s') if !self.view.grouped => {
                self.view.sort_mode = self.view.sort_mode.next(unix);
                view_changed = true;
            }
            KeyCode::Char('s') => {
                self.view.group_sort = self.view.group_sort.next(unix);
                view_changed = true;
            }
            // `k` moves up and `j` moves down, as in vim and less.
            KeyCode::Up | KeyCode::Char('k') => move_selection(&mut self.table_state, rows, -1),
            KeyCode::Down | KeyCode::Char('j') => move_selection(&mut self.table_state, rows, 1),
            KeyCode::PageUp => {
                let page = self.table_layout.page_rows as isize;
                move_selection(&mut self.table_state, rows, -page);
            }
            KeyCode::PageDown => {
                let page = self.table_layout.page_rows as isize;
                move_selection(&mut self.table_state, rows, page);
            }
            // Jump by the full row count; `move_selection` clamps to the first or last row.
            KeyCode::Home | KeyCode::Char('g') => {
                move_selection(&mut self.table_state, rows, -(rows as isize));
            }
            KeyCode::End | KeyCode::Char('G') => {
                move_selection(&mut self.table_state, rows, rows as isize);
            }
            KeyCode::Char('i') => self.show_inspector = !self.show_inspector,
            // `n` switches between service names (`:https`) and port numbers (`:443`).
            KeyCode::Char('n') => {
                self.view.numeric = !self.view.numeric;
                self.addr_width = self.addr_width.max(address_column_width_named(
                    &self.all_sockets,
                    names(&self.view),
                ));
            }
            KeyCode::Char('?') => self.show_help = true,
            // `t` shows or hides live traffic, for a calmer table.
            KeyCode::Char('t') => self.view.hide_traffic = !self.view.hide_traffic,
            // `c` switches colours on and off, whatever `NO_COLOR` or `--no-color` started with.
            KeyCode::Char('c') => {
                self.no_color = !self.no_color;
                self.set_notice(if self.no_color {
                    "colours off"
                } else {
                    "colours on"
                });
            }
            // `r` turns host names for remote addresses on and off. Lookups go to the DNS
            // server, so they only start once asked for.
            KeyCode::Char('r') => {
                self.view.resolve = !self.view.resolve;
                if self.view.resolve {
                    let resolver = self.resolver.get_or_insert_with(resolve::Resolver::new);
                    fill_hosts(&mut self.all_sockets, Some(resolver));
                    self.set_notice("host names on: remote addresses are looked up via DNS");
                } else {
                    fill_hosts(&mut self.all_sockets, None);
                }
                view_changed = true;
            }
            // `y` copies the address (or PID in the process view), `Y` the PID (or command
            // line), through the terminal's clipboard support (OSC 52).
            KeyCode::Char(c @ ('y' | 'Y')) => {
                let (socket, group) = self.selection();
                return match copy_target(c == 'Y', socket, group, &self.proc_map) {
                    Ok((text, message)) => {
                        self.set_notice(message);
                        KeyOutcome::WriteToTerminal(clipboard::osc52(&text))
                    }
                    Err(reason) => {
                        self.set_notice(reason);
                        KeyOutcome::Continue
                    }
                };
            }
            _ => {}
        }

        if view_changed {
            self.rebuild();
            if let Some(reselect) = reselect {
                apply_reselect(
                    reselect,
                    &mut self.table_state,
                    &self.visible_sockets,
                    &self.visible_groups,
                    &self.proc_map,
                );
            }
        }
        KeyOutcome::Continue
    }

    /// Keys while typing a search after `/`.
    fn search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.view.search_query.clear();
                self.searching = false;
            }
            KeyCode::Enter => {
                self.searching = false;
                return;
            }
            KeyCode::Backspace => {
                self.view.search_query.pop();
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.view.search_query.push(c);
            }
            _ => return,
        }
        self.rebuild();
    }

    fn set_notice(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
    }

    /// Takes a fresh snapshot once the refresh interval has passed, unless paused.
    pub fn tick(&mut self) {
        if self.last_tick.elapsed() < self.interval {
            return;
        }
        // Reset `last_tick` every interval even while paused so unpausing starts a fresh period.
        self.last_tick = Instant::now();
        if self.paused {
            return;
        }
        match load_snapshot(&mut self.meter) {
            Ok((sockets, map)) => {
                self.all_sockets = sockets;
                self.proc_map = map;
                let resolver = self.resolver.as_mut().filter(|_| self.view.resolve);
                fill_hosts(&mut self.all_sockets, resolver);
                self.history.record(&self.all_sockets, &self.proc_map);
                self.refresh_error = None;
                self.addr_width = self.addr_width.max(address_column_width_named(
                    &self.all_sockets,
                    names(&self.view),
                ));
                self.new_sockets.update(&self.all_sockets, Instant::now());
                self.rebuild();
            }
            // Keep showing the last good snapshot and report the failure in the header; a
            // transient `/proc` error should not end the session.
            Err(err) => self.refresh_error = Some(err.to_string()),
        }
    }
}

/// Service names for ports, unless `n` / `--numeric` asked for numbers.
fn names(view: &ViewOptions) -> Option<&'static services::ServiceNames> {
    (!view.numeric).then(services::system)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_sockets::TcpState;
    use crate::proc_map::ProcessInfo;
    use crossterm::event::KeyEventKind;
    use std::collections::HashMap;

    fn socket(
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
            remote_host: None,
        }
    }

    /// Two processes: curl with one connection, cupsd with a listener and a UDP socket.
    fn app() -> App {
        let sockets = vec![
            socket(
                "tcp",
                "10.0.0.2:5000",
                "140.82.113.26:443",
                TcpState::Established,
                1,
            ),
            socket("tcp", "127.0.0.1:631", "0.0.0.0:0", TcpState::Listen, 2),
            socket("udp", "0.0.0.0:5353", "0.0.0.0:0", TcpState::Close, 3),
        ];
        let owner = |pid, name: &str| ProcessInfo {
            pid,
            name: name.to_string(),
            cmdline: Some(format!("/usr/bin/{name}")),
        };
        let proc_map = HashMap::from([
            (1, vec![owner(300, "curl")]),
            (2, vec![owner(100, "cupsd")]),
            (3, vec![owner(100, "cupsd")]),
        ]);
        let view = ViewOptions {
            numeric: true,
            ..ViewOptions::default()
        };
        App::with_snapshot(
            Duration::from_secs(1),
            view,
            diag::TrafficMeter::default(),
            sockets,
            proc_map,
            HashMap::new(),
        )
    }

    fn press(app: &mut App, code: KeyCode) -> KeyOutcome {
        app.handle_key(KeyEvent::new_with_kind(
            code,
            KeyModifiers::NONE,
            KeyEventKind::Press,
        ))
    }

    fn selected_inode(app: &App) -> Option<u64> {
        app.selection().0.map(|s| s.inode)
    }

    #[test]
    fn quits_on_q_and_ctrl_c() {
        let mut app = app();
        assert_eq!(press(&mut app, KeyCode::Char('q')), KeyOutcome::Quit);
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(app.handle_key(ctrl_c), KeyOutcome::Quit);
    }

    #[test]
    fn moves_with_j_k_and_jumps_with_g() {
        let mut app = app();
        assert_eq!(app.row_count(), 3);
        let first = selected_inode(&app);
        press(&mut app, KeyCode::Char('j'));
        let second = selected_inode(&app);
        assert_ne!(first, second);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(selected_inode(&app), first);
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.table_state.selected(), Some(2));
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.table_state.selected(), Some(0));
    }

    #[test]
    fn search_typing_filters_and_esc_clears() {
        let mut app = app();
        press(&mut app, KeyCode::Char('/'));
        for c in "curl".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        // While typing, letters go to the search, not to commands: `q` doesn't quit.
        assert_eq!(app.row_count(), 1);
        assert_eq!(press(&mut app, KeyCode::Enter), KeyOutcome::Continue);
        assert!(!app.searching);
        assert_eq!(app.view.search_query, "curl");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.row_count(), 3);
        assert!(app.view.search_query.is_empty());
    }

    #[test]
    fn process_view_round_trip_keeps_the_place() {
        let mut app = app();
        // Select cupsd's listener, then switch to processes: the cursor lands on cupsd.
        while selected_inode(&app) != Some(2) {
            press(&mut app, KeyCode::Char('j'));
        }
        press(&mut app, KeyCode::Char('P'));
        assert!(app.view.grouped);
        assert_eq!(app.selection().1.map(|g| g.name.as_str()), Some("cupsd"));
        // Enter lists just cupsd's two sockets; Esc goes back to all three.
        press(&mut app, KeyCode::Enter);
        assert!(!app.view.grouped);
        assert_eq!(app.row_count(), 2);
        assert!(app.owner_label.is_some());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.row_count(), 3);
        assert!(app.owner_label.is_none());
    }

    #[test]
    fn help_swallows_the_next_key() {
        let mut app = app();
        press(&mut app, KeyCode::Char('?'));
        assert!(app.show_help);
        // `q` only closes the help; a second `q` quits.
        assert_eq!(press(&mut app, KeyCode::Char('q')), KeyOutcome::Continue);
        assert!(!app.show_help);
        assert_eq!(press(&mut app, KeyCode::Char('q')), KeyOutcome::Quit);
    }

    #[test]
    fn copy_writes_the_clipboard_sequence_and_says_so() {
        let mut app = app();
        // The first row is the established connection (default order); `y` copies its remote.
        match press(&mut app, KeyCode::Char('y')) {
            KeyOutcome::WriteToTerminal(bytes) => assert!(bytes.starts_with("\u{1b}]52;c;")),
            other => panic!("expected a clipboard write, got {other:?}"),
        }
        assert!(app.notice.is_some());
    }

    #[test]
    fn protocol_filter_cycles_and_narrows() {
        let mut app = app();
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.view.proto_filter, ProtoFilter::Tcp);
        assert_eq!(app.row_count(), 2);
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.view.proto_filter, ProtoFilter::Udp);
        assert_eq!(app.row_count(), 1);
    }

    /// Whether any cell of a drawn frame has a colour.
    fn draws_colour(app: &mut App) -> bool {
        let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 20))
            .expect("test terminal");
        terminal.draw(|frame| app.draw(frame)).expect("draw");
        terminal.backend().buffer().content.iter().any(|cell| {
            cell.fg != ratatui::style::Color::Reset || cell.bg != ratatui::style::Color::Reset
        })
    }

    #[test]
    fn c_switches_colours_off_and_on() {
        let mut app = app();
        app.no_color = false;
        assert!(draws_colour(&mut app));
        press(&mut app, KeyCode::Char('c'));
        assert!(app.no_color);
        assert!(!draws_colour(&mut app));
        press(&mut app, KeyCode::Char('c'));
        assert!(!app.no_color);
        assert!(draws_colour(&mut app));
    }

    #[test]
    fn no_color_option_starts_without_colour() {
        let view = ViewOptions {
            no_color: true,
            ..ViewOptions::default()
        };
        let app = App::with_snapshot(
            Duration::from_secs(1),
            view,
            diag::TrafficMeter::default(),
            Vec::new(),
            InodeMap::default(),
            HashMap::new(),
        );
        assert!(app.no_color);
    }
}
