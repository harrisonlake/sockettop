# socktop

A terminal-based network socket monitor for Linux built in Rust with `ratatui` and `crossterm`. `socktop` reads `/proc/net/{tcp,tcp6,udp,udp6}` and maps socket inodes to owning processes via `/proc/<pid>/fd`, offering both a one-shot stdout snapshot (`--once`) and an interactive terminal UI.

<img width="1920" height="1163" alt="socktop-preview" src="https://github.com/user-attachments/assets/60dc049a-66aa-4819-93d4-74a50ebcef0b" />

## Features

* **Protocol & State Coverage:** Monitors `tcp`, `tcp6`, `udp`, and `udp6` sockets, decoding little-endian hex addresses/ports and formatting unconnected UDP sockets as `UNCONN`.
* **Fits Long IPv6 Addresses:** The `LOCAL` and `REMOTE` columns widen to fit the longest address (up to 47 characters, a full IPv6 address with port). In the TUI they only grow during a session, so the table does not jump sideways as connections come and go, and they never squeeze out the `PROCESS` column on narrower terminals.
* **Live Filtering, Search & Sorting:** Cycle state filters (`f`), filter by protocol (`p`), search interactively (`/`) across process names, PIDs, IP addresses, exact ports, protocol, and state, and sort (`s`) by local port, remote port, or PID.
* **Socket Inspector (`[i]`):** Toggle a detail pane for the selected row showing protocol, state, owning user (name from `/etc/passwd` and `UID`), `inode`, local/remote endpoints (with the exact kernel form when it differs, such as IPv4-mapped IPv6 `::ffff:x.x.x.x`), send/receive queue sizes, and the owning process with its full command line.
* **Shared Sockets:** When several processes hold the same socket (for example a forking server such as `nginx` or `sshd`), the table shows the lowest PID with a `(+N)` count, the inspector lists the others, and search matches any of them.
* **Pause & Snapshot Modes:** Pause live polling (`Space`) to inspect a static view, set custom refresh intervals (`--interval-ms <ms>`), or print a single plain-text table and exit (`--once`).
* **Testability:** Pure UI snapshot rendering (`UiSnapshot`) and `ratatui::backend::TestBackend` tests verify layouts and inspector output without requiring a live terminal.

## Architecture

`socktop` is organized into five focused modules:

* **`src/main.rs`:** Parses CLI flags (`--once`, `--interval-ms`, `--help`), manages filter/sort/search/selection state, runs the `crossterm` event loop with safe terminal restoration, and implements `--once` stdout formatting.
* **`src/net_sockets.rs`:** Parses `/proc/net/{tcp,tcp6,udp,udp6}`, decodes IPv4 and IPv6 hex endpoints and `TcpState` codes, normalizes IPv4-mapped IPv6 display addresses, and skips malformed or transient lines.
* **`src/proc_map.rs`:** Walks `/proc/<pid>/fd` to parse `socket:[<inode>]` symlinks and reads `/proc/<pid>/comm` and `/proc/<pid>/cmdline`, building an inode-to-owners lookup map (every `ProcessInfo` holding the socket, lowest PID first) while tolerating exiting or restricted processes.
* **`src/users.rs`:** Parses `/etc/passwd` into a `UID`-to-user-name map for the inspector, falling back to the bare `UID` for accounts from other sources such as LDAP.
* **`src/ui.rs`:** Renders the status header, scrollable socket table, optional `[i]` socket inspector pane, and context-sensitive footer using `ratatui`.

## Installation & Usage

### Build and Run

```bash
# Build release binary
cargo build --release

# Run interactive TUI with default 1000 ms refresh interval
cargo run

# Run interactive TUI with a 500 ms refresh interval
cargo run -- --interval-ms 500

# Print a single socket snapshot to stdout and exit
cargo run -- --once

```

### Format, Lint & Test

```bash
cargo fmt && cargo clippy && cargo test

```

## Keybindings

| Key | Mode | Action |
| --- | --- | --- |
| `↑` or `k` / `↓` or `j` | Normal | Move row selection up / down |
| `PgUp` / `PgDn` | Normal | Move selection up / down by one screen of rows |
| `g` or `Home` / `G` or `End` | Normal | Jump to the first / last row |
| `/` | Normal | Enter live search mode |
| `f` | Normal | Cycle socket state filter (adapted to active protocol filter) |
| `p` | Normal | Cycle protocol filter (`ALL` -> `TCP` -> `UDP`) |
| `s` | Normal | Cycle sort mode (`DEFAULT` -> `LOCAL-PORT` -> `REMOTE-PORT` -> `PID`) |
| `i` | Normal | Toggle the socket details inspector pane |
| `Space` | Normal | Pause or resume `/proc` polling |
| `Esc` | Normal | Clear active search query (when non-empty) |
| `q` or `Ctrl+C` | Normal | Quit `socktop` and restore terminal state |
| Type / `Backspace` | Search | Edit search query and update matching rows live |
| `Enter` | Search | Keep search query and return to normal navigation |
| `Esc` | Search | Clear search query and exit search mode |

## Permissions & Platform Notes

* **Linux `/proc` Requirement:** `socktop` relies on Linux's `/proc/net/*` and `/proc/<pid>/fd` pseudo-filesystems and is intended for Linux systems.
* **Unmapped Sockets & Process Visibility:** Sockets without an active owning process (such as `TIME-WAIT` sockets) or sockets belonging to processes owned by other users may show `-` in the table and `unmapped / permission denied` in the inspector unless `socktop` runs with sufficient privileges (for example via `sudo` or appropriate capabilities).
