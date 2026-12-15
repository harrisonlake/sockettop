# Changelog

Every release of SocketTop, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/): from 1.0 on, what the README's
[Stability](README.md#stability) section lists only changes in a new major version.

SocketTop was called **socktop** up to v0.8.0.

## [Unreleased]

## [1.0.0] - 2026-12-15

The first stable release. From here on, the command-line flags, the `--json` format and the
exit codes listed in the README's [Stability](README.md#stability) section only change in a
new major version.

### Added

- `--no-color` starts the interactive view without colour, and `c` switches colours off
  and on while it runs.
- This changelog.
- Release archives include the `LICENSE` file.

### Changed

- The README starts with a short Quick start, and its reference sections are reordered. It now
  explains why seeing every owner needs `sudo`, and how SocketTop behaves in containers.

### Fixed

- On light terminal themes the selected row was dark text on a dark grey bar, and the key hints
  were pale grey on white. Both are readable now; the selected row's text is always white.

## [0.9.0] - 2026-12-15

### Changed

- **Renamed to SocketTop.** The command is now `sockettop`, and so are the release archives, the
  man page and the shell completions. The old repository address redirects to the new one.
- `--json` output starts with `"version": 1`. The version only goes up for a change that could
  break a script; new fields can appear without it changing.

### Added

- `-d` / `--delay <seconds>` sets the refresh interval like `top`, such as `-d 0.5`.
  `--interval-ms` still works.
- A Stability section in the README: what 1.0 promises to keep.
- The minimum Rust version, 1.88, is declared and checked in CI.

### Fixed

- Any user could stop SocketTop from starting by creating a Unix socket whose path isn't valid
  UTF-8; in the interactive view every refresh failed. Now only that path shows a `�`.
- Control and text-direction characters in process names, command lines, socket paths and user
  names reached the terminal as commands. They are now shown as visible escapes such as
  `\x1b[31m`, in every view and in `--json`. Host names from DNS that aren't real host names are
  dropped.
- The view no longer waits indefinitely if the kernel doesn't answer a traffic request.

## [0.8.0] - 2026-12-15

### Added

- Host names for remote addresses (`r`, `-r` / `--resolve`), such as
  `lb-140-82-121-3-fra.github.com:https`. Off by default, because each address is sent to your
  DNS server. Lookups run in the background; search matches host names; `--json` endpoints gain
  a `host` field.
- A graph of the last minute of download and upload speed in the inspector, for the selected
  connection or process.
- `s` in the process view sorts by sockets, traffic or name.

## [0.7.0] - 2026-12-15

### Added

- Live traffic (`t`): each TCP connection's download and upload speed, and each process's total
  in the process view. `s` can sort the busiest first.
- The inspector shows totals sent and received, round-trip time and retransmits for TCP
  connections, and the process at the other end of a connected Unix socket.
- `--json` gains a `traffic` object for TCP connections and a `peer` inode for Unix sockets.

## [0.6.0] - 2026-12-15

### Added

- Service names for ports from `/etc/services`, such as `:https`; `n` or `-n` / `--numeric` shows
  numbers. `--json` endpoints gain a `service` field.
- Raw sockets (`--proto raw`), the ones `ping` and DHCP clients use.
- A key list on `?`.

### Changed

- The key hints fit on one line; on narrow terminals the least-used ones drop out first.

### Fixed

- On narrow terminals the socket table gives up whole columns instead of cutting off addresses.

## [0.5.0] - 2026-12-15

### Added

- Unix domain sockets (`p` until the header says `UNIX`, or `--proto unix`), with filters,
  search, sorting, the process view, the inspector, copy, `--once` and `--json`.
- The MIT licence.

## [0.4.0] - 2026-12-15

### Added

- Copy to the clipboard: `y` copies the selected address, `Y` the PID; in the process view, the
  PID and the command line.
- `NO_COLOR` support.
- A man page and bash, zsh and fish completions in every release archive.

### Fixed

- Long process names were cut off in the process view on narrow terminals.

## [0.3.2] - 2026-12-15

### Fixed

- LIVE was cut off the header on narrower terminals; the header now leaves out its least useful
  parts first.
- The process table's counts ran into the process name.

## [0.3.1] - 2026-12-15

### Changed

- LIVE is red, so it stands apart from the green ESTABLISHED connections.

## [0.3.0] - 2026-12-15

### Added

- The process view (`P`): one row per process with its socket counts. `Enter` lists one
  process's sockets and `Esc` goes back; `--group` starts there or prints it with `--once`.

## [0.2.1] - 2026-12-15

### Added

- An ARM64 Linux binary in every release.
- CI on x86-64 and ARM64, and releases built and published by GitHub Actions.

## [0.2.0] - 2026-12-14

### Added

- `--json` output.
- `--proto`, `--state` and `--search` flags, for one-shot output and as the starting filters.
- `--version` / `-V`.
- A hint when other users' socket owners are hidden, and an explanation in the inspector.
- A green dot on connections opened in the last few seconds.
- Mouse support: the wheel scrolls and a click selects a row.

## [0.1.1] - 2026-12-14

### Fixed

- Long IPv6 addresses were cut off in the table and misaligned `--once` output.

## [0.1.0] - 2026-12-14

### Added

- The inspector shows the owning user, queue sizes and the full command line.
- Sockets held by several processes show `name (+N)` and list the others.
- `PgUp` / `PgDn`, `g` / `Home` and `G` / `End`.

## [0.0.3] - 2026-12-14

### Changed

- Shorter key hints that wrap on narrow terminals.

## [0.0.2] - 2026-12-14

### Fixed

- `j` and `k` were reversed.
- The selection drifted to other sockets as rows came and went.
- The table was titled "TCP Sockets" while showing UDP too.
- A crash left the terminal in raw mode.
- A single failed refresh closed the program.
- `--help` printed to stderr and exited with an error.

## [0.0.1] - 2026-11-25

### Added

- First version: a live table of TCP and UDP sockets with their owning processes, read from
  `/proc`, with state and protocol filters, search, sorting, an inspector, pause, and `--once`.

[Unreleased]: https://github.com/harrisonlake/sockettop/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/harrisonlake/sockettop/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/harrisonlake/sockettop/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/harrisonlake/sockettop/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/harrisonlake/sockettop/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/harrisonlake/sockettop/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/harrisonlake/sockettop/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/harrisonlake/sockettop/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/harrisonlake/sockettop/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/harrisonlake/sockettop/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/harrisonlake/sockettop/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/harrisonlake/sockettop/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/harrisonlake/sockettop/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/harrisonlake/sockettop/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/harrisonlake/sockettop/compare/v0.0.3...v0.1.0
[0.0.3]: https://github.com/harrisonlake/sockettop/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/harrisonlake/sockettop/compare/4f96258...v0.0.2
[0.0.1]: https://github.com/harrisonlake/sockettop/commit/4f96258
