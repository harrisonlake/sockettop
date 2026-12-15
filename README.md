# SocketTop

[![CI](https://github.com/harrisonlake/sockettop/actions/workflows/ci.yml/badge.svg)](https://github.com/harrisonlake/sockettop/actions/workflows/ci.yml)

See every socket on your Linux machine and the program behind it, live in your terminal: TCP, UDP, raw and Unix sockets, who owns them, who they talk to, and how fast. Or print one snapshot as a table or as JSON for scripts.

<img width="1600" height="969" alt="SocketTop in a terminal: live TCP sockets with their state, addresses and owning process, and a details pane for the selected connection" src="docs/screenshot.webp" />

## Quick start

Download the archive for your machine from the [latest release](https://github.com/harrisonlake/sockettop/releases/latest) (`x86_64` or `aarch64`, as `uname -m` says), then:

```bash
tar -xzf sockettop-*-x86_64-linux.tar.gz
sudo install -Dm755 sockettop /usr/local/bin/sockettop
sockettop
```

The binary is static, so it runs on any Linux of that architecture. Run it with `sudo` to see the owners of other users' sockets too.

Inside, `↑`/`↓` or `j`/`k` move, `/` searches, `P` groups by program, `i` shows details, `?` lists every key, and `q` quits.

## Features

**See everything**

* TCP, UDP and raw sockets over IPv4 and IPv6, and Unix domain sockets (`p` cycles them), each with its state, addresses and owning process.
* Ports by name from `/etc/services` (`:https`, `:domain`), or as numbers with `n`.
* Host names for remote addresses with `r` (off by default, because each address is sent to your DNS server).
* Live traffic for every TCP connection (`↓1.2M ↑40K` per second), from the kernel's socket diagnostics, with no `sudo` needed. `t` hides it.
* New connections marked with a `●` for a few seconds.

**Find what you're after**

* Filter by state (`f`) and protocol (`p`), search as you type (`/`) across names, PIDs, addresses, ports and host names, and sort (`s`) by port, PID or traffic.
* Group by program (`P`): one row per process with its socket counts and speed, sortable by sockets, traffic or name. `Enter` lists one program's sockets.

**Understand a connection**

* The details pane (`i`) shows the owning user, queue sizes, the full command line, totals sent and received, round-trip time, retransmits, a graph of the last minute's speed, and for a Unix socket, the process at the other end.
* When several processes share a socket, the table shows `name (+N)` and the details list them all.
* Without `sudo`, rows whose owner Linux hides show `-`, and SocketTop says so instead of leaving you guessing.

**Use it your way**

* Copy an address, PID, path or command line with `y` / `Y` (through the terminal, so it works over SSH).
* Mouse scrolling and clicking, colours off with `c`, `--no-color` or `NO_COLOR`, and a layout that fits narrow terminals by dropping whole columns instead of cutting off addresses.
* `--once` prints one table and `--json` one JSON document, both filtered by `--proto`, `--state` and `--search`, for scripts and `jq`.
* A man page and bash, zsh and fish completions come in every release.

## Installation

Each [release](https://github.com/harrisonlake/sockettop/releases/latest) has a static binary for **x86-64** and **ARM64** Linux (such as a Raspberry Pi or an ARM server), with no system libraries needed. Each archive has a `.sha256` file to check it:

```bash
sha256sum -c sockettop-<version>-x86_64-linux.tar.gz.sha256
tar -xzf sockettop-<version>-x86_64-linux.tar.gz
```

Install the binary, the man page and the shell completions:

```bash
sudo install -Dm755 sockettop /usr/local/bin/sockettop
sudo install -Dm644 sockettop.1 /usr/local/share/man/man1/sockettop.1
sudo install -Dm644 completions/sockettop.bash /usr/share/bash-completion/completions/sockettop
sudo install -Dm644 completions/_sockettop /usr/share/zsh/site-functions/_sockettop
sudo install -Dm644 completions/sockettop.fish /usr/share/fish/vendor_completions.d/sockettop.fish
```

Or build it from [crates.io](https://crates.io/crates/sockettop), with Rust 1.88 or newer:

```bash
cargo install sockettop
```

## Usage

```bash
# The interactive view
sockettop

# Refresh every half second (the default is one second)
sockettop -d 0.5

# Start already searching for nginx
sockettop --search nginx

# Start with host names for remote addresses
sockettop --resolve

# Start without colour (c switches it back on)
sockettop --no-color

# One table of listening TCP sockets, then exit
sockettop --once --proto tcp --state listen

# One row per program with its socket counts
sockettop --once --group

# One snapshot as JSON
sockettop --json
```

`sockettop --help` lists every option, and `man sockettop` explains them.

## Keys

| Key | Action |
| --- | --- |
| `↑` / `k`, `↓` / `j` | Move the selection up / down |
| `PgUp` / `PgDn` | Move one screen up / down |
| `g` / `Home`, `G` / `End` | Jump to the first / last row |
| `/` | Search as you type; `Enter` keeps the search, `Esc` clears it |
| `f` | Cycle the state filter (adapted to the protocol shown) |
| `p` | Cycle the protocol: `ALL` (TCP, UDP and raw), `TCP`, `UDP`, `RAW`, `UNIX` |
| `s` | Cycle the sort: `DEFAULT`, `LOCAL-PORT`, `REMOTE-PORT`, `PID`, `TRAFFIC` (Unix sockets: `DEFAULT`, `PATH`, `PID`); in the process view `SOCKETS`, `TRAFFIC`, `NAME` |
| `P` | Switch between one row per socket and one row per process |
| `Enter` | In the process view, list the selected process's sockets |
| `Esc` | Clear the search, or go back to all sockets after `Enter` |
| `i` | Show or hide the details pane |
| `n` | Switch between service names (`:https`) and port numbers (`:443`) |
| `t` | Show or hide live traffic |
| `c` | Switch colours off or on |
| `r` | Turn host names for remote addresses on or off (looked up via DNS) |
| `y` | Copy the remote address (the local one for listening or unconnected sockets), or a Unix socket's path; in the process view, the PID |
| `Y` | Copy the owner's PID; in the process view, the full command line |
| `Space` | Pause or resume refreshing |
| `?` | Show every key; any key closes the list |
| `q` / `Ctrl+C` | Quit |
| Scroll wheel / click | Move the selection three rows / select the clicked row |

Copying uses the terminal's own clipboard support (OSC 52); in tmux, enable it with `set -g set-clipboard on`. Hold `Shift` to select text with the mouse.

## JSON output

`--json` prints one object with the format `version`, a `hidden_owners` count and a `sockets` array, one socket per line. The `--proto`, `--state` and `--search` flags filter it.

```json
{"version": 1, "hidden_owners": 0, "sockets": [
  {"proto": "tcp", "state": "LISTEN", "local": {"address": "127.0.0.1", "port": 8080, "service": "http-alt", "host": null}, "remote": {"address": "0.0.0.0", "port": 0, "service": null, "host": null}, "uid": 1000, "user": "alice", "inode": 42100, "tx_queue": 0, "rx_queue": 0, "traffic": {"bytes_sent": 0, "bytes_received": 0, "rtt_ms": 0.000, "retransmits": 0}, "owners": [{"pid": 1200, "name": "python3", "cmdline": "python3 -m http.server 8080"}]}
]}
```

```bash
# Every listening TCP port and the program behind it
sockettop --json --proto tcp --state listen | jq -r '.sockets[] | "\(.local.port)\t\(.owners[0].name // "-")"'
```

* `version` is the format's version, currently `1`. It goes up only for a change that could break a script (a field renamed, removed, or given another meaning); new fields can appear without it changing, so ignore fields you don't know.
* `state` uses the same labels as the table (`ESTABLISHED`, `LISTEN`, `UNCONN`, ...).
* `address` is shown as in the table: IPv4-mapped IPv6 is unwrapped to plain IPv4.
* `service` is the port's name from `/etc/services` (`null` for unnamed and ephemeral ports, and always with `--numeric`). For raw sockets, `port` is the IP protocol number and `service` its name.
* `host` is the address's host name from a reverse DNS lookup, only with `--resolve` (otherwise `null`, as it is for the local address and for addresses without a name).
* `traffic` holds a TCP connection's totals from the kernel: `bytes_sent` (data sent, retransmissions included), `bytes_received`, `rtt_ms` and `retransmits`; `null` for other sockets. A single snapshot has no speeds; watch them in the interactive view.
* `user` is `null` when the UID has no entry in `/etc/passwd`; `cmdline` is `null` for kernel threads.
* Text from processes and the file system (`name`, `cmdline`, `path`, `user`) shows control characters as escapes such as `\n` and `\x1b`, as on screen, and bytes that aren't UTF-8 as `�`.
* `hidden_owners` counts the listed sockets whose owner exists but could not be read because it belongs to another user; running with `sudo` reveals them.
* `owners` lists every process holding the socket, lowest PID first, and is empty when the owner is hidden or the socket is kernel-held (such as `TIME-WAIT`).
* Unix sockets (`--proto unix`) add `type` (`stream`, `dgram` or `seqpacket`), `path` (`null` when unnamed) and `peer` (the inode at the other end), and have `null` for `local`, `remote`, `tx_queue` and `rx_queue`. Their `uid` and `user` come from the owning process, so they are `null` when the owner is hidden:

  ```json
  {"proto": "unix", "type": "stream", "path": "/run/user/1000/bus", "peer": null, "state": "LISTEN", "local": null, "remote": null, "uid": 1000, "user": "alice", "inode": 20112, "tx_queue": null, "rx_queue": null, "traffic": null, "owners": [{"pid": 900, "name": "dbus-broker", "cmdline": null}]}
  ```

## Notes

* **Linux only:** SocketTop reads Linux's `/proc/net/*` and `/proc/<pid>/fd`, and the kernel's socket diagnostics.
* **Hidden owners:** without root, Linux hides which process owns another user's socket. Those rows show `-`; for five seconds after launch the header says how many there are, and the details pane says whether a `-` is hidden by permissions or a kernel-held socket such as `TIME-WAIT`, which has no owner at all.
* **Seeing every owner needs `sudo`:** run `sudo sockettop` to see the owners of other users' sockets. SocketTop deliberately ships no setuid bit or Linux capability to do this without `sudo`: either would let every user on the machine see every other user's programs and their connections.
* **Containers:** SocketTop works inside a container (even a minimal one such as busybox), where it sees that container's own sockets and processes. On the host it sees only the host's network, so a container with its own network (Docker's default) doesn't appear there; one started with `--network host` does.
* **Safe with untrusted names:** any user can name a process or a socket path, and choose odd bytes or terminal escape codes. SocketTop shows such characters as visible escapes (`\x1b[31m`) and keeps working when a path isn't valid UTF-8.
* **Load:** a refresh reads every process's open files. On a desktop the interactive view uses a few percent of one core; with 10,000 sockets open, about 11% at the default one-second interval (`-d 2` halves that).

## Stability

From 1.0 on, these stay stable within the same major version, so scripts and habits keep working:

* **Command-line flags** and their meaning, including the short forms (`-n`, `-r`, `-d`, `-V`, `-h`), and `NO_COLOR`.
* **The `--json` format:** existing fields keep their names and meaning. New fields may be added; a breaking change raises `version`.
* **Exit codes:** `0` on success, `1` when reading sockets fails, `2` for a usage error.

Not covered: the exact look of the interactive view and of `--once`'s plain-text table (columns may be added, widths change with the terminal), and the keys of the interactive view, which may gain new ones. For scripting, use `--json`.

## Development

```bash
cargo fmt && cargo clippy && cargo test
```

[CI](.github/workflows/ci.yml) runs the same checks on every push and pull request, with clippy warnings treated as errors, runs the tests on x86-64 and ARM64, and builds with the minimum supported Rust (1.88). `tests/cli.rs` runs the real binary; the interactive view is tested through `ratatui`'s `TestBackend` without a terminal.

### Architecture

* **`src/main.rs`:** parses the command line, filters, sorts and searches the snapshot, prints `--once` output, and runs the terminal: raw mode, the alternate screen, and restoring it even after a panic.
* **`src/app.rs`:** the interactive view's state, and what each key, mouse click and refresh does to it; the event loop in `main.rs` only draws, waits for input and passes it on.
* **`src/ui.rs`:** draws the header, the socket and process tables, the details pane, the key list and the footer with `ratatui`.
* **`src/net_sockets.rs`:** parses `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}`, decodes addresses and states, and skips malformed or transient lines.
* **`src/proc_map.rs`:** walks `/proc/<pid>/fd` for `socket:[<inode>]` links and reads each process's name and command line, building an inode-to-owners map.
* **`src/diag.rs`:** talks to the kernel's netlink socket diagnostics (`sock_diag`) for TCP byte counters, round-trip times and retransmits, and the peers of Unix sockets, and turns successive counters into speeds.
* **`src/groups.rs`:** groups sockets by owning process for the `P` view and `--once --group`.
* **`src/json.rs`:** formats a snapshot as JSON for `--json`, written by hand to keep dependencies to a minimum.
* **`src/resolve.rs`:** looks up host names on background threads through the system resolver, caching every answer; used only with `r` / `--resolve`.
* **`src/services.rs`:** reads `/etc/services`, `/etc/protocols` and the ephemeral port range to name ports and the protocols of raw sockets.
* **`src/text.rs`:** shows control and text-direction characters in outside text as visible escapes, and accepts only real host names from DNS.
* **`src/users.rs`:** detects root and maps UIDs to user names from `/etc/passwd`.
* **`src/clipboard.rs`:** builds the OSC 52 escape sequence that asks the terminal to copy text.

### Releasing

Pushing a version tag runs the [release workflow](.github/workflows/release.yml). It checks that the tag matches the version in `Cargo.toml`, builds and tests both static binaries, and publishes the release with the tag's annotation as its notes:

```bash
# After bumping `version` in Cargo.toml, updating CHANGELOG.md and committing:
git tag -a vX.Y.Z --cleanup=verbatim -F notes.md
git push origin master vX.Y.Z
```

`--cleanup=verbatim` keeps Markdown headings in the notes; without it git drops lines starting with `#`.

## Changelog

Every release and what changed in it is in [CHANGELOG.md](CHANGELOG.md).

## License

MIT. See [LICENSE](LICENSE).
