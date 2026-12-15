# SocketTop

[![CI](https://github.com/harrisonlake/sockettop/actions/workflows/ci.yml/badge.svg)](https://github.com/harrisonlake/sockettop/actions/workflows/ci.yml)

SocketTop is a terminal-based network socket monitor for Linux built in Rust with `ratatui` and `crossterm`. Its command, `sockettop`, reads `/proc/net/{tcp,tcp6,udp,udp6}` and maps socket inodes to owning processes via `/proc/<pid>/fd`, offering an interactive terminal UI as well as one-shot snapshots as a plain-text table (`--once`) or JSON (`--json`).

<img width="1600" height="969" alt="SocketTop in a terminal: live TCP sockets with their state, addresses and owning process, and a details pane for the selected connection" src="docs/screenshot.webp" />

> SocketTop was called **socktop** up to v0.8. The command is now `sockettop`; old links to `github.com/harrisonlake/socktop` still lead here.

## Features

* **Protocol & State Coverage:** Monitors `tcp`, `tcp6`, `udp`, and `udp6` sockets, decoding little-endian hex addresses/ports and formatting unconnected UDP sockets as `UNCONN`.
* **Fits Long IPv6 Addresses:** The `LOCAL` and `REMOTE` columns widen to fit the longest address (up to 47 characters, a full IPv6 address with port). In the TUI they only grow during a session, so the table does not jump sideways as connections come and go, and they never squeeze out the `PROCESS` column on narrower terminals.
* **Live Filtering, Search & Sorting:** Cycle state filters (`f`), filter by protocol (`p`), search interactively (`/`) across process names, PIDs, IP addresses, exact ports, protocol, and state, and sort (`s`) by local port, remote port, PID, or traffic.
* **Group by Process (`P`):** Switch to one row per process with its socket count, TCP/UDP split, listeners, established connections, and number of remote hosts, busiest first. The inspector shows the process's command, user, the addresses it listens on, and the hosts it talks to most. `Enter` lists just that process's sockets and `Esc` goes back. Sockets with no readable owner are grouped last as `(no owner)`. `--group` starts in this view, or prints it with `--once`.
* **Filter Flags:** `--proto`, `--state`, and `--search` filter `--once` and `--json` output, and set where the interactive view starts (`sockettop --search nginx` opens already filtered). Combinations that can never match, such as `--proto udp --state listen`, are refused with an explanation.
* **New Connections Highlighted:** Connections opened since the previous refresh are marked with a green `●` and shown in bold for three seconds. Sockets already open at launch are not marked.
* **Mouse Support:** The scroll wheel moves the selection three rows at a time, and clicking a row selects it. Hold `Shift` to select text with the mouse as usual.
* **Honest About Hidden Owners:** Without root, Linux hides which process owns another user's socket. For five seconds after launch the header says how many owners are hidden (`12 owners hidden - run with sudo to see them`), and the inspector explains each `-` row: hidden by permissions, or a kernel-held socket such as `TIME-WAIT` that has no owner at all. `--json` reports the same count as `hidden_owners`.
* **Socket Inspector (`[i]`):** Toggle a detail pane for the selected row showing protocol, state, owning user (name from `/etc/passwd` and `UID`), `inode`, local/remote endpoints (with the exact kernel form when it differs, such as IPv4-mapped IPv6 `::ffff:x.x.x.x`), send/receive queue sizes, and the owning process with its full command line.
* **Shared Sockets:** When several processes hold the same socket (for example a forking server such as `nginx` or `sshd`), the table shows the lowest PID with a `(+N)` count, the inspector lists the others, and search matches any of them.
* **Pause & Snapshot Modes:** Pause live polling (`Space`) to inspect a static view, set custom refresh intervals (`-d <seconds>`, like `top`), or print a single plain-text table and exit (`--once`).
* **JSON Output for Scripts:** `--json` prints one snapshot as JSON and exits: every socket with its protocol, state, endpoints, user, inode, queue sizes, and all owning processes with their command lines, ready to pipe into `jq`.
* **Unix Domain Sockets (`--proto unix`):** Press `p` until the header says `UNIX`, or start with `--proto unix`, to see the local sockets programs use to talk to each other (D-Bus, Wayland, PipeWire, Docker and the like) from `/proc/net/unix`. The table shows each socket's type (`stream`, `dgram`, `seqpacket`), state (`LISTEN`, `CONNECTED`, `UNCONN`), path, and owning process. Abstract names start with `@`; unnamed sockets, such as the client end of most connections, show `-`. Filters, search (by path), sorting (`s`: by path), the process view, the inspector, `--once`, and `--json` all work on them. They are a separate mode rather than part of `ALL` because a desktop typically has hundreds of them.
* **Live Traffic (`t`):** Every TCP connection shows how fast it is downloading and uploading right now (`↓1.2M ↑ 40K`, per second), and the process view adds up each program's connections, so you can see at a glance what is using the network. Idle connections leave the column blank so busy ones stand out, and `s` can sort the busiest first. The inspector adds totals sent and received, round-trip time, and retransmits. The column is the first to go on a narrower terminal, so it never squeezes the addresses, and `t` hides it. The figures come from the kernel's socket diagnostics (the interface `ss` uses), which normal users can read for every socket; UDP has no such counters. `--json` includes each TCP connection's totals.
* **Traffic History:** The inspector graphs the selected connection's or process's download and upload speed over the last minute (`▁▂▅█▃`), each scaled to its own peak, so you can tell a steady stream from bursts.
* **Host Names (`r`, `--resolve`):** Shows who a connection is with, such as `lb-140-82-112-25.github.com:https` instead of `140.82.112.25:https`. Off by default, because each remote address is sent to your DNS server for a reverse lookup. Lookups run in the background so the table never waits, each address is looked up once, and long names keep their end (`…github.com:https`) so the domain stays readable. Search matches host names too, and the process view's "Talking to" list uses them. With `--once` and `--json`, sockettop waits up to two seconds for the answers; `--json` adds a `host` field to each endpoint.
* **Process View Sorting:** `s` in the process view sorts by socket count, traffic (busiest program first), or name.
* **Unix Peers:** For a connected Unix socket the inspector shows what is on the other end: its process and, when it is the listening side, its path. `--json` gives the peer's inode as `peer`.
* **Service Names (`n`):** Ports are shown by their names from `/etc/services`, such as `140.82.112.25:https` or `127.0.0.53:domain`, read once at startup with no network lookups. Ports from the kernel's ephemeral range (the random local port of an outgoing connection) keep their numbers, since a name registered for such a port has nothing to do with the connection. Press `n` or start with `-n` / `--numeric` for plain port numbers. Search matches names too, so `/https` finds every connection to port 443, and the inspector shows both (`140.82.112.25:443 (https)`).
* **Raw Sockets (`--proto raw`):** The sockets `ping`, DHCP clients and packet tools use, from `/proc/net/raw` and `raw6`. They are part of `ALL`; their "port" is the IP protocol they receive, shown by name (`[::]:ipv6-icmp`).
* **Key List (`?`):** Every key with a short description, in a box over the table. The footer is a single line that shows the most useful keys, and on narrow terminals leaves out the least used ones first; `? help` and `q quit` always stay.
* **Narrow Terminals:** Below about 96 columns the socket table gives up whole columns, least useful first (`PROTO`, then `PID`, then long state names), so full addresses with their ports stay readable instead of being cut off.
* **Copy to Clipboard (`y` / `Y`):** `y` copies the selected socket's remote address (its local address for listening or unconnected sockets), `Y` its owner's PID. In the process view, `y` copies the PID and `Y` the full command line. It uses the terminal's own clipboard support (OSC 52), so it works over SSH with no extra tools; in tmux, enable it with `set -g set-clipboard on`.
* **`NO_COLOR`:** Set the `NO_COLOR` environment variable to draw the interactive view without colour, following [no-color.org](https://no-color.org). The selected row is shown reversed instead.
* **Man Page & Shell Completions:** `sockettop(1)` and completions for bash, zsh, and fish come in every release archive.
* **Testability:** Pure UI snapshot rendering (`UiSnapshot`) and `ratatui::backend::TestBackend` tests verify layouts and inspector output without requiring a live terminal.

## Architecture

`sockettop` is organized into thirteen focused modules:

* **`src/main.rs`:** Parses CLI flags (`--once`, `--json`, the filter flags, `-d`/`--delay`, `--version`, `--help`), filters, sorts and searches the snapshot, prints `--once` output, and runs the terminal: raw mode, the alternate screen, and restoring it even after a panic.
* **`src/app.rs`:** The interactive view's state, and what each key, mouse click and refresh does to it; the event loop in `main.rs` only draws, waits for input and passes it on.
* **`src/net_sockets.rs`:** Parses `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}`, decodes IPv4 and IPv6 hex endpoints and `TcpState` codes, normalizes IPv4-mapped IPv6 display addresses, and skips malformed or transient lines.
* **`src/proc_map.rs`:** Walks `/proc/<pid>/fd` to parse `socket:[<inode>]` symlinks and reads `/proc/<pid>/comm` and `/proc/<pid>/cmdline`, building an inode-to-owners lookup map (every `ProcessInfo` holding the socket, lowest PID first) while tolerating exiting or restricted processes.
* **`src/text.rs`:** Shows control and text-direction characters in process names, command lines, socket paths and user names as visible escapes (`\x1b`), so text chosen by another user can't send commands to your terminal, and accepts only real host names from DNS.
* **`src/users.rs`:** Detects whether `sockettop` runs as root, and parses `/etc/passwd` into a `UID`-to-user-name map for the inspector, falling back to the bare `UID` for accounts from other sources such as LDAP.
* **`src/groups.rs`:** Groups sockets by owning process for the `P` view and `--once --group`: per-process counts, listening addresses, and remote hosts.
* **`src/json.rs`:** Formats a snapshot as JSON for `--json`, written by hand (with full string escaping) to keep dependencies to a minimum.
* **`src/diag.rs`:** Talks to the kernel's netlink socket diagnostics (`sock_diag`) for TCP byte counters, round-trip times and retransmits, and the peers of Unix sockets, and turns successive counters into speeds.
* **`src/resolve.rs`:** Looks up host names for remote addresses on background threads through the system resolver, caching every answer; used only with `r` / `--resolve`.
* **`src/services.rs`:** Reads `/etc/services`, `/etc/protocols`, and the ephemeral port range to name ports (`443` → `https`) and the IP protocols of raw sockets.
* **`src/clipboard.rs`:** Builds the OSC 52 escape sequence (with its own small base64 encoder) that asks the terminal to put copied text on the clipboard.
* **`src/ui.rs`:** Renders the status header, scrollable socket table, optional `[i]` socket inspector pane, and context-sensitive footer using `ratatui`.

## Installation & Usage

### Download

Each [release](https://github.com/harrisonlake/sockettop/releases/latest) has a static binary for **x86-64** and **ARM64** Linux (such as a Raspberry Pi or an ARM server), with no system libraries needed:

```bash
# Pick x86_64 or aarch64 to match `uname -m`
tar -xzf sockettop-<version>-x86_64-linux.tar.gz
./sockettop
```

Each archive has a `.sha256` file to check it with `sha256sum -c`. Or build from source with `cargo install --git https://github.com/harrisonlake/sockettop` (Rust 1.88 or newer).

Each archive also has the man page and shell completions, from [`docs/sockettop.1`](docs/sockettop.1) and [`completions/`](completions):

```bash
sudo install -Dm755 sockettop /usr/local/bin/sockettop
sudo install -Dm644 sockettop.1 /usr/local/share/man/man1/sockettop.1
sudo install -Dm644 completions/sockettop.bash /usr/share/bash-completion/completions/sockettop
sudo install -Dm644 completions/_sockettop /usr/share/zsh/site-functions/_sockettop
sudo install -Dm644 completions/sockettop.fish /usr/share/fish/vendor_completions.d/sockettop.fish
```

### Build and Run

```bash
# Build release binary
cargo build --release

# Run interactive TUI with default 1000 ms refresh interval
cargo run

# Run interactive TUI refreshing every half second
cargo run -- -d 0.5

# Print a single socket snapshot to stdout and exit
cargo run -- --once

# Print a single snapshot as JSON and exit
cargo run -- --json

# Only listening TCP sockets, as a table
cargo run -- --once --proto tcp --state listen

# Start the interactive view already searching for nginx
cargo run -- --search nginx

# One row per process with its socket counts
cargo run -- --once --group

# Show the version
cargo run -- --version
```

### JSON Output

`--json` prints one object with the format `version`, a `hidden_owners` count and a `sockets` array, one socket per line. The `--proto`, `--state`, and `--search` flags filter it.

```json
{"version": 1, "hidden_owners": 0, "sockets": [
  {"proto": "tcp", "state": "LISTEN", "local": {"address": "127.0.0.1", "port": 8080, "service": "http-alt", "host": null}, "remote": {"address": "0.0.0.0", "port": 0, "service": null, "host": null}, "uid": 1000, "user": "alice", "inode": 42100, "tx_queue": 0, "rx_queue": 0, "traffic": {"bytes_sent": 0, "bytes_received": 0, "rtt_ms": 0.000, "retransmits": 0}, "owners": [{"pid": 1200, "name": "python3", "cmdline": "python3 -m http.server 8080"}]}
]}
```

* `version` is the format's version, currently `1`. It goes up only for a change that could break a script (a field renamed, removed, or given another meaning); new fields can appear without it changing, so ignore fields you don't know.
* `state` uses the same labels as the table (`ESTABLISHED`, `LISTEN`, `UNCONN`, ...).
* `address` is shown as in the table: IPv4-mapped IPv6 is unwrapped to plain IPv4.
* Text from processes and the file system (`name`, `cmdline`, `path`, `user`) shows control characters as escapes such as `\n` and `\x1b`, as on screen, and bytes that aren't UTF-8 as `�`.
* `traffic` holds a TCP connection's totals from the kernel: `bytes_sent` (data sent, retransmissions included), `bytes_received`, `rtt_ms`, and `retransmits`; `null` for other sockets. A single snapshot has no speeds; watch them in the TUI.
* `host` is the address's host name from a reverse DNS lookup, only with `--resolve` (otherwise `null`, as it is for the local address and for addresses without a name).
* `service` is the port's name from `/etc/services` (`null` for unnamed and ephemeral ports, and always with `--numeric`). For raw sockets, `port` is the IP protocol number and `service` its name.
* `user` is `null` when the UID has no entry in `/etc/passwd`; `cmdline` is `null` for kernel threads.
* `hidden_owners` counts the listed sockets whose owner exists but could not be read because it belongs to another user; running with `sudo` reveals them.
* `owners` lists every process holding the socket, lowest PID first, and is empty when the owner is hidden or the socket is kernel-held (such as `TIME-WAIT`).
* Unix sockets (`--proto unix`) add `type` (`stream`, `dgram`, or `seqpacket`) and `path` (`null` when unnamed), and have `null` for `local`, `remote`, `tx_queue`, and `rx_queue`. Their `uid` and `user` come from the owning process, so they are `null` when the owner is hidden:

  ```json
  {"proto": "unix", "type": "stream", "path": "/run/user/1000/bus", "peer": null, "state": "LISTEN", "local": null, "remote": null, "uid": 1000, "user": "alice", "inode": 20112, "tx_queue": null, "rx_queue": null, "traffic": null, "owners": [{"pid": 900, "name": "dbus-broker", "cmdline": null}]}
  ```

```bash
# Every listening TCP port and the program behind it
sockettop --json --proto tcp --state listen | jq -r '.sockets[] | "\(.local.port)\t\(.owners[0].name // "-")"'
```

### Format, Lint & Test

```bash
cargo fmt && cargo clippy && cargo test
```

[CI](.github/workflows/ci.yml) runs the same checks on every push and pull request, with clippy warnings treated as errors, and runs the tests on both x86-64 and ARM64.

### Releasing

Pushing a version tag runs the [release workflow](.github/workflows/release.yml). It checks that the tag matches the version in `Cargo.toml`, builds and tests both static binaries, and publishes the release with the tag's annotation as its notes:

```bash
# After bumping `version` in Cargo.toml and committing:
git tag -a v0.2.1 --cleanup=verbatim -F notes.md
git push origin master v0.2.1
```

`--cleanup=verbatim` keeps Markdown headings in the notes; without it git drops lines starting with `#`.

## Keybindings

| Key | Mode | Action |
| --- | --- | --- |
| `↑` or `k` / `↓` or `j` | Normal | Move row selection up / down |
| `PgUp` / `PgDn` | Normal | Move selection up / down by one screen of rows |
| `g` or `Home` / `G` or `End` | Normal | Jump to the first / last row |
| `/` | Normal | Enter live search mode |
| `f` | Normal | Cycle socket state filter (adapted to active protocol filter) |
| `p` | Normal | Cycle protocol filter (`ALL` -> `TCP` -> `UDP` -> `RAW` -> `UNIX`); `ALL` is every TCP, UDP, and raw socket |
| `s` | Normal | Cycle sort mode (`DEFAULT` -> `LOCAL-PORT` -> `REMOTE-PORT` -> `PID` -> `TRAFFIC`; for Unix sockets `DEFAULT` -> `PATH` -> `PID`); in the process view `SOCKETS` -> `TRAFFIC` -> `NAME` |
| `P` | Normal | Switch between one row per socket and one row per process |
| `Enter` | Processes | List the selected process's sockets |
| `Esc` | Normal | Go back to all sockets after `Enter` on a process |
| `i` | Normal | Toggle the socket or process details inspector pane |
| `n` | Normal | Switch between service names (`:https`) and port numbers (`:443`) |
| `t` | Normal | Show or hide the live TRAFFIC column |
| `r` | Normal | Turn host names for remote addresses on or off (looked up via DNS) |
| `?` | Normal | Show every key; any key closes it |
| `y` | Normal | Copy the remote address (local for listening or unconnected sockets), or a Unix socket's path; in the process view, the PID |
| `Y` | Normal | Copy the owner's PID; in the process view, the full command line |
| `Space` | Normal | Pause or resume `/proc` polling |
| `Esc` | Normal | Clear active search query (when non-empty) |
| `q` or `Ctrl+C` | Normal | Quit `sockettop` and restore terminal state |
| Scroll wheel | Any | Move the selection three rows up / down |
| Left click | Any | Select the clicked row |
| Type / `Backspace` | Search | Edit search query and update matching rows live |
| `Enter` | Search | Keep search query and return to normal navigation |
| `Esc` | Search | Clear search query and exit search mode |

## Permissions & Platform Notes

* **Linux `/proc` Requirement:** `sockettop` relies on Linux's `/proc/net/*` and `/proc/<pid>/fd` pseudo-filesystems and is intended for Linux systems.
* **Unmapped Sockets & Process Visibility:** Sockets without an active owning process (such as `TIME-WAIT` sockets) or sockets belonging to processes owned by other users show `-` in the table, and the inspector says which of the two it is, unless `sockettop` runs with sufficient privileges (for example via `sudo` or appropriate capabilities).

* **Safe with untrusted names:** Any user can name a process or a socket path, and choose odd bytes or terminal escape codes. SocketTop shows such characters as visible escapes (`\x1b[31m`) and keeps working when a path isn't valid UTF-8.
* **Load:** A refresh reads every process's open files. On a desktop the interactive view uses a few percent of one core; with 10,000 sockets open, about 11% at the default one-second interval (`-d 2` halves that).

## Stability

From 1.0 on, these stay stable within the same major version, so scripts and habits keep working:

* **Command-line flags** and their meaning, including the short forms (`-n`, `-r`, `-d`, `-V`, `-h`).
* **The `--json` format:** existing fields keep their names and meaning. New fields may be added; a breaking change raises `version`.
* **Exit codes:** `0` on success, `1` when reading sockets fails, `2` for a usage error.

Not covered: the exact look of the interactive view and of `--once`'s plain-text table (columns may be added, widths change with the terminal), and the keys of the interactive view, which may gain new ones. For scripting, use `--json`.

## License

MIT. See [LICENSE](LICENSE).
