//! Parses Linux `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6,unix}` socket tables into typed entries.
//!
//! Keeps IPv4 and IPv6 hex decoding and UDP state formatting isolated here so the
//! TUI and process mapper work with standard `std::net::SocketAddr` values. Unix domain
//! sockets have no IP endpoints; they carry a [`UnixInfo`] instead.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::Path;

use crate::diag::Traffic;
use crate::services::{ServiceNames, format_addr};

/// Returns the IP address as shown in the table: IPv4-mapped IPv6 (`::ffff:a.b.c.d`) becomes
/// plain IPv4.
pub fn display_ip(addr: SocketAddr) -> IpAddr {
    match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip => ip,
    }
}

/// Formats a `SocketAddr`, unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as `a.b.c.d:port`.
pub fn format_socket_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(_) => addr.to_string(),
        SocketAddr::V6(v6) => {
            // Unwrap dual-stack `::ffff:a.b.c.d` addresses into plain IPv4 `a.b.c.d:port`.
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port())).to_string()
            } else {
                // Keep native IPv6 formatting (including brackets around the address).
                addr.to_string()
            }
        }
    }
}

/// Narrowest address column: fits any IPv4 endpoint (`255.255.255.255:65535`, 21 characters)
/// with a character to spare, so IPv4-only tables look as they always have.
pub const MIN_ADDR_WIDTH: usize = 22;

/// Widest address column: the longest possible endpoint, a full IPv6 address with brackets and
/// port (`[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535`, 47 characters).
pub const MAX_ADDR_WIDTH: usize = 47;

/// Returns the address column width that fits every local and remote endpoint in `sockets`,
/// as displayed by [`format_socket_addr`], within [`MIN_ADDR_WIDTH`]..=[`MAX_ADDR_WIDTH`].
#[cfg(test)]
pub fn address_column_width(sockets: &[SocketEntry]) -> usize {
    address_column_width_named(sockets, None)
}

/// [`address_column_width`] for addresses shown with service names from `names`, when set.
pub fn address_column_width_named(sockets: &[SocketEntry], names: Option<&ServiceNames>) -> usize {
    sockets
        .iter()
        .filter(|sock| sock.unix.is_none())
        .flat_map(|sock| {
            [sock.local_addr, sock.remote_addr].map(|addr| format_addr(names, sock.proto, addr))
        })
        .map(|addr| addr.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(MIN_ADDR_WIDTH, MAX_ADDR_WIDTH)
}

/// TCP connection states corresponding to kernel hex codes `01`..=`0B`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    /// Active connection (`TCP_ESTABLISHED`, `0x01`).
    Established,
    /// Outgoing connection attempt (`TCP_SYN_SENT`, `0x02`).
    SynSent,
    /// Incoming connection request seen (`TCP_SYN_RECV`, `0x03`).
    SynRecv,
    /// Local end closed and sent FIN (`TCP_FIN_WAIT1`, `0x04`).
    FinWait1,
    /// Awaiting final FIN from remote end (`TCP_FIN_WAIT2`, `0x05`).
    FinWait2,
    /// Waiting enough time to ensure remote saw FIN ack (`TCP_TIME_WAIT`, `0x06`).
    TimeWait,
    /// Socket is closed (`TCP_CLOSE`, `0x07`).
    Close,
    /// Remote end closed; waiting for local close (`TCP_CLOSE_WAIT`, `0x08`).
    CloseWait,
    /// Remote closed after local FIN; waiting for final ACK (`TCP_LAST_ACK`, `0x09`).
    LastAck,
    /// Socket is listening for incoming connections (`TCP_LISTEN`, `0x0A`).
    Listen,
    /// Both ends closed simultaneously (`TCP_CLOSING`, `0x0B`).
    Closing,
    /// Unrecognized state byte preserved for visibility.
    Unknown(u8),
}

impl TcpState {
    /// Converts a kernel hex state code (such as `"0A"`) into a [`TcpState`].
    pub fn from_hex_byte(hex: &str) -> Result<Self, String> {
        // Parse the 2-digit hex state column from `/proc/net/*`.
        let code = u8::from_str_radix(hex, 16)
            .map_err(|e| format!("invalid TCP state hex '{hex}': {e}"))?;

        // Map known kernel TCP state constants, preserving any unexpected byte value.
        Ok(match code {
            0x01 => Self::Established,
            0x02 => Self::SynSent,
            0x03 => Self::SynRecv,
            0x04 => Self::FinWait1,
            0x05 => Self::FinWait2,
            0x06 => Self::TimeWait,
            0x07 => Self::Close,
            0x08 => Self::CloseWait,
            0x09 => Self::LastAck,
            0x0A => Self::Listen,
            0x0B => Self::Closing,
            other => Self::Unknown(other),
        })
    }

    /// Returns the human-readable uppercase state label used across CLI and TUI views.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Established => "ESTABLISHED",
            Self::SynSent => "SYN-SENT",
            Self::SynRecv => "SYN-RECV",
            Self::FinWait1 => "FIN-WAIT-1",
            Self::FinWait2 => "FIN-WAIT-2",
            Self::TimeWait => "TIME-WAIT",
            Self::Close => "CLOSE",
            Self::CloseWait => "CLOSE-WAIT",
            Self::LastAck => "LAST-ACK",
            Self::Listen => "LISTEN",
            Self::Closing => "CLOSING",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// Parsed representation of a single socket row from `/proc/net/*`.
#[derive(Debug, Clone, PartialEq)]
pub struct SocketEntry {
    /// Protocol label displayed in tables (`"tcp"`, `"tcp6"`, `"udp"`, `"udp6"`, `"raw"`, `"raw6"`,
    /// or `"unix"`).
    pub proto: &'static str,
    /// Local IP address and port; `0.0.0.0:0` for Unix sockets, which have none.
    pub local_addr: SocketAddr,
    /// Remote IP address and port; `0.0.0.0:0` for Unix sockets, which have none.
    pub remote_addr: SocketAddr,
    /// Kernel socket state (decoded via [`TcpState`]; see [`parse_unix_line`] for Unix sockets).
    pub state: TcpState,
    /// Numeric user ID owning the socket. `/proc/net/unix` has none, so Unix sockets take their
    /// owning process's user, and stay `None` when the owner is hidden.
    pub uid: Option<u32>,
    /// Socket inode number used to join against `/proc/<pid>/fd`.
    pub inode: u64,
    /// Bytes queued for sending (TCP: not yet acknowledged by the peer).
    pub tx_queue: u32,
    /// Bytes received but not yet read by the owning process.
    pub rx_queue: u32,
    /// Type and path of a Unix domain socket; `None` for TCP and UDP sockets.
    pub unix: Option<UnixInfo>,
    /// Byte counters and live rates of a TCP connection, from the kernel's socket
    /// diagnostics; `None` for other sockets, and for TCP sockets the kernel has no counters for.
    pub traffic: Option<Traffic>,
    /// Host name of the remote address, from a reverse DNS lookup; only with `r` / `--resolve`.
    pub remote_host: Option<String>,
}

/// The type of a Unix domain socket, from the `Type` column of `/proc/net/unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnixKind {
    /// `SOCK_STREAM` (`0001`): a connection, like TCP.
    Stream,
    /// `SOCK_DGRAM` (`0002`): separate messages, like UDP.
    Dgram,
    /// `SOCK_SEQPACKET` (`0005`): a connection that keeps message boundaries.
    SeqPacket,
    /// Any other type code, kept for visibility.
    Other(u16),
}

impl UnixKind {
    fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Stream,
            2 => Self::Dgram,
            5 => Self::SeqPacket,
            other => Self::Other(other),
        }
    }

    /// Lowercase name shown in the TYPE column and in JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Dgram => "dgram",
            Self::SeqPacket => "seqpacket",
            Self::Other(_) => "unknown",
        }
    }
}

/// What a Unix domain socket has instead of IP endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixInfo {
    /// Socket type.
    pub kind: UnixKind,
    /// Filesystem path it is bound to; abstract names start with `@`. `None` for unnamed
    /// sockets, such as the client end of most connections.
    pub path: Option<String>,
    /// Inode of the socket at the other end of the connection, when connected.
    pub peer: Option<u64>,
}

/// Width of the TYPE column in the Unix socket view: the longest type, `seqpacket`.
pub const UNIX_KIND_WIDTH: usize = 9;

/// Identifies one socket across refreshes.
///
/// The inode alone is not unique: kernel-held sockets such as `TIME-WAIT` all report inode `0`,
/// so the protocol and both endpoints are part of the key.
pub type SocketKey = (&'static str, SocketAddr, SocketAddr, u64);

/// Builds the [`SocketKey`] for `entry`.
pub fn socket_key(entry: &SocketEntry) -> SocketKey {
    (
        entry.proto,
        entry.local_addr,
        entry.remote_addr,
        entry.inode,
    )
}

/// Decodes the `tx_queue:rx_queue` column (two 8-digit hex values) into byte counts.
fn parse_queues(token: &str) -> Result<(u32, u32), String> {
    let (tx_hex, rx_hex) = token
        .split_once(':')
        .ok_or_else(|| format!("missing ':' in queue column '{token}'"))?;
    let tx = u32::from_str_radix(tx_hex, 16)
        .map_err(|e| format!("invalid tx_queue hex '{tx_hex}': {e}"))?;
    let rx = u32::from_str_radix(rx_hex, 16)
        .map_err(|e| format!("invalid rx_queue hex '{rx_hex}': {e}"))?;
    Ok((tx, rx))
}

/// Decodes an 8-character hex IPv4 endpoint (`XXXXXXXX:PPPP`) into a [`SocketAddr`].
fn parse_ipv4_endpoint(token: &str) -> Result<SocketAddr, String> {
    // Split `<hex_ip>:<hex_port>` into address and port hex strings.
    let (ip_hex, port_hex) = token
        .split_once(':')
        .ok_or_else(|| format!("missing ':' in endpoint '{token}'"))?;

    // Reject truncated or oversized IPv4 hex fields before decoding.
    if ip_hex.len() != 8 {
        return Err(format!("expected 8 hex chars for IPv4, got '{}'", ip_hex));
    }

    // `/proc/net/tcp` stores IPv4 addresses as a 32-bit value in little-endian byte order.
    let raw_ip =
        u32::from_str_radix(ip_hex, 16).map_err(|e| format!("invalid IPv4 hex '{ip_hex}': {e}"))?;
    let octets = raw_ip.to_le_bytes();
    let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);

    // Ports in `/proc/net/*` are stored in big-endian (network) hex order.
    let port = u16::from_str_radix(port_hex, 16)
        .map_err(|e| format!("invalid port hex '{port_hex}': {e}"))?;

    Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Decodes a 32-character hex IPv6 endpoint (`XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:PPPP`) into a [`SocketAddr`].
fn parse_ipv6_endpoint(token: &str) -> Result<SocketAddr, String> {
    // Split `<hex_ipv6>:<hex_port>` into the 128-bit address and 16-bit port fields.
    let (ip_hex, port_hex) = token
        .split_once(':')
        .ok_or_else(|| format!("missing ':' in endpoint '{token}'"))?;

    // Require all 32 hex nibbles for a full 128-bit IPv6 address.
    if ip_hex.len() != 32 {
        return Err(format!("expected 32 hex chars for IPv6, got '{}'", ip_hex));
    }

    // `/proc/net/tcp6` prints four 32-bit words; each word's bytes appear in little-endian order.
    let mut bytes = [0u8; 16];
    let (chunks, _) = ip_hex.as_bytes().as_chunks::<8>();
    for (word_idx, chunk) in chunks.iter().enumerate() {
        let chunk_str =
            std::str::from_utf8(chunk).map_err(|e| format!("non-UTF8 IPv6 hex chunk: {e}"))?;
        let word = u32::from_str_radix(chunk_str, 16)
            .map_err(|e| format!("invalid IPv6 word hex '{chunk_str}': {e}"))?;
        // Convert each 32-bit word from host/little-endian representation into byte order.
        let word_bytes = word.to_le_bytes();
        let start = word_idx * 4;
        bytes[start..start + 4].copy_from_slice(&word_bytes);
    }

    let ip = Ipv6Addr::from(bytes);
    // Decode the big-endian hex port suffix.
    let port = u16::from_str_radix(port_hex, 16)
        .map_err(|e| format!("invalid port hex '{port_hex}': {e}"))?;

    // Scope ID `0` and flowinfo `0` match `/proc/net/tcp6`, which omits link-local scope numbers.
    Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
}

/// Parses a single non-header line from `/proc/net/{tcp,tcp6,udp,udp6,raw,raw6}`.
fn parse_socket_line(
    line: &str,
    proto: &'static str,
    endpoint_parser: fn(&str) -> Result<SocketAddr, String>,
) -> Result<SocketEntry, String> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    // Standard `/proc/net/*` rows have at least 10 whitespace-separated columns:
    // sl, local_address, rem_address, st, tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout, inode.
    if cols.len() < 10 {
        return Err(format!("expected at least 10 columns, got {}", cols.len()));
    }

    // Extract local/remote endpoints, socket state, owner UID, and kernel socket inode.
    let local_addr = endpoint_parser(cols[1])?;
    let remote_addr = endpoint_parser(cols[2])?;
    let state = TcpState::from_hex_byte(cols[3])?;
    let (tx_queue, rx_queue) = parse_queues(cols[4])?;
    let uid = cols[7]
        .parse::<u32>()
        .map_err(|e| format!("invalid uid '{}': {e}", cols[7]))?;
    let inode = cols[9]
        .parse::<u64>()
        .map_err(|e| format!("invalid inode '{}': {e}", cols[9]))?;

    Ok(SocketEntry {
        proto,
        local_addr,
        remote_addr,
        state,
        uid: Some(uid),
        inode,
        tx_queue,
        rx_queue,
        unix: None,
        traffic: None,
        remote_host: None,
    })
}

/// The lines of a `/proc/net/*` file, read as bytes. Unix socket paths can hold any byte,
/// including ones that aren't UTF-8; reading them as text would fail the whole file, so such
/// bytes become `�` instead and only that one path shows it.
fn lossy_lines<R: BufRead>(mut reader: R) -> impl Iterator<Item = io::Result<String>> {
    let mut buf = Vec::new();
    std::iter::from_fn(move || {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => None,
            Ok(_) => {
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                }
                Some(Ok(String::from_utf8_lossy(&buf).into_owned()))
            }
            Err(err) => Some(Err(err)),
        }
    })
}

/// Reads a `/proc/net/*` reader, skipping the header and malformed rows.
fn parse_tcp_reader<R: BufRead>(
    reader: R,
    proto: &'static str,
    endpoint_parser: fn(&str) -> Result<SocketAddr, String>,
) -> io::Result<Vec<SocketEntry>> {
    let mut entries = Vec::new();

    for (idx, line_res) in lossy_lines(reader).enumerate() {
        let line = line_res?;
        // First line is always column headers (`sl local_address rem_address ...`).
        if idx == 0 {
            continue;
        }
        // Ignore empty trailing or blank lines.
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Transient kernel updates can emit short or partial lines; skip rather than failing the whole read.
        if let Ok(entry) = parse_socket_line(trimmed, proto, endpoint_parser) {
            entries.push(entry);
        }
    }

    Ok(entries)
}

/// Parses IPv4 TCP sockets from `/proc/net/tcp` (or a mock file in tests).
pub fn parse_proc_net_tcp(path: &Path) -> io::Result<Vec<SocketEntry>> {
    // Stream the file through a buffered reader to avoid allocating the whole table as one string.
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "tcp", parse_ipv4_endpoint)
}

/// Parses IPv6 TCP sockets from `/proc/net/tcp6` (or a mock file in tests).
pub fn parse_proc_net_tcp6(path: &Path) -> io::Result<Vec<SocketEntry>> {
    // Stream IPv6 TCP rows using the 32-character hex endpoint parser.
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "tcp6", parse_ipv6_endpoint)
}

/// Parses IPv4 UDP sockets from `/proc/net/udp` (or a mock file in tests).
pub fn parse_proc_net_udp(path: &Path) -> io::Result<Vec<SocketEntry>> {
    // Stream IPv4 UDP rows using the shared `/proc/net` line parser.
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "udp", parse_ipv4_endpoint)
}

/// Parses IPv4 raw sockets from `/proc/net/raw`. The "port" of a raw socket is the IP protocol
/// it receives, such as `1` for ICMP.
pub fn parse_proc_net_raw(path: &Path) -> io::Result<Vec<SocketEntry>> {
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "raw", parse_ipv4_endpoint)
}

/// Parses IPv6 raw sockets from `/proc/net/raw6`, such as ICMPv6 (protocol `58`).
pub fn parse_proc_net_raw6(path: &Path) -> io::Result<Vec<SocketEntry>> {
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "raw6", parse_ipv6_endpoint)
}

/// Parses IPv6 UDP sockets from `/proc/net/udp6` (or a mock file in tests).
pub fn parse_proc_net_udp6(path: &Path) -> io::Result<Vec<SocketEntry>> {
    // Stream IPv6 UDP rows using the shared `/proc/net` line parser.
    let file = File::open(path)?;
    parse_tcp_reader(BufReader::new(file), "udp6", parse_ipv6_endpoint)
}

/// `__SO_ACCEPTCON` in the `Flags` column of `/proc/net/unix`: the socket is listening.
const UNIX_ACCEPTCON: u32 = 0x0001_0000;

/// Parses one data row of `/proc/net/unix`:
///
/// ```text
/// Num       RefCount Protocol Flags    Type St Inode Path
/// 0000000000000000: 00000002 00000000 00010000 0001 01 12345 /run/user/1000/bus
/// ```
///
/// The state maps onto [`TcpState`] so filters and colours work unchanged: the listening flag is
/// `Listen`, and the socket states `01`..=`04` (unconnected, connecting, connected,
/// disconnecting) are `Close`, `SynSent`, `Established`, and `Closing`.
/// [`display_state_for_proto`] gives them their Unix names.
pub fn parse_unix_line(line: &str) -> Result<SocketEntry, String> {
    // The inode is padded with spaces and the path may contain spaces, so walk the seven fixed
    // fields one at a time and keep everything after them as the path.
    let mut rest = line;
    let mut fields = [""; 7];
    for field in &mut fields {
        rest = rest.trim_start_matches(' ');
        let end = rest.find(' ').unwrap_or(rest.len());
        *field = &rest[..end];
        rest = &rest[end..];
    }
    let [_num, _refcount, _protocol, flags, kind, state, inode] = fields;
    if inode.is_empty() {
        return Err(format!("short /proc/net/unix line '{line}'"));
    }

    let hex32 = |v: &str| u32::from_str_radix(v, 16).map_err(|e| format!("invalid hex '{v}': {e}"));
    let flags = hex32(flags)?;
    let kind = UnixKind::from_code(
        u16::from_str_radix(kind, 16).map_err(|e| format!("invalid type '{kind}': {e}"))?,
    );
    let state = if flags & UNIX_ACCEPTCON != 0 {
        TcpState::Listen
    } else {
        match hex32(state)? {
            1 => TcpState::Close,
            2 => TcpState::SynSent,
            3 => TcpState::Established,
            4 => TcpState::Closing,
            other => TcpState::Unknown(other as u8),
        }
    };
    let inode = inode
        .parse()
        .map_err(|e| format!("invalid inode '{inode}': {e}"))?;
    let path = rest.strip_prefix(' ').filter(|p| !p.is_empty());

    let none = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    Ok(SocketEntry {
        proto: "unix",
        local_addr: none,
        remote_addr: none,
        state,
        uid: None,
        inode,
        tx_queue: 0,
        rx_queue: 0,
        unix: Some(UnixInfo {
            kind,
            path: path.map(|p| crate::text::printable(p).into_owned()),
            peer: None,
        }),
        traffic: None,
        remote_host: None,
    })
}

/// Parses Unix domain sockets from `/proc/net/unix` (or a mock file in tests), skipping the
/// header and malformed rows.
pub fn parse_proc_net_unix(path: &Path) -> io::Result<Vec<SocketEntry>> {
    let reader = BufReader::new(File::open(path)?);
    let mut entries = Vec::new();
    for (idx, line) in lossy_lines(reader).enumerate() {
        let line = line?;
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = parse_unix_line(&line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Returns a display state label suited to the socket protocol.
pub fn display_state_for_proto(proto: &str, state: TcpState) -> &'static str {
    if proto == "unix" {
        return match state {
            TcpState::Close => "UNCONN",
            TcpState::SynSent => "CONNECTING",
            TcpState::Established => "CONNECTED",
            TcpState::Closing => "DISCONNECTING",
            other => other.as_str(),
        };
    }
    // UDP and raw sockets report kernel state `07` (`TCP_CLOSE`) when unconnected; show `UNCONN`.
    if matches!(proto, "udp" | "udp6" | "raw" | "raw6") {
        match state {
            TcpState::Close => "UNCONN",
            TcpState::Established => "ESTABLISHED",
            other => other.as_str(),
        }
    } else {
        state.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn decodes_little_endian_ipv4_and_port() {
        // `0100007F:0050` -> 127.0.0.1:80
        let addr = parse_ipv4_endpoint("0100007F:0050").expect("valid IPv4 endpoint");
        assert_eq!(
            addr,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 80))
        );
    }

    #[test]
    fn decodes_ipv6_loopback_and_port() {
        // Loopback `::1` in four little-endian 32-bit words, port `01BB` = 443.
        let addr = parse_ipv6_endpoint("00000000000000000000000001000000:01BB")
            .expect("valid IPv6 endpoint");
        assert_eq!(
            addr,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0))
        );
    }

    #[test]
    fn parses_tcp_entries_and_skips_malformed_lines() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42100 1 0000000000000000 100 0 0 10 0
   1: malformed_line_here
";
        let entries = parse_tcp_reader(Cursor::new(sample), "tcp", parse_ipv4_endpoint)
            .expect("reader should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proto, "tcp");
        assert_eq!(entries[0].state, TcpState::Listen);
        assert_eq!(entries[0].inode, 42100);
        assert_eq!((entries[0].tx_queue, entries[0].rx_queue), (0, 0));
    }

    #[test]
    fn decodes_tx_and_rx_queue_sizes() {
        assert_eq!(parse_queues("00000010:000001F4"), Ok((16, 500)));
        assert!(parse_queues("00000010").is_err());
        assert!(parse_queues("zz:00").is_err());
    }

    #[test]
    fn parses_tcp6_entries() {
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 99001 1 0000000000000000 100 0 0 10 0
";
        let entries = parse_tcp_reader(Cursor::new(sample), "tcp6", parse_ipv6_endpoint)
            .expect("reader should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proto, "tcp6");
        assert_eq!(
            entries[0].local_addr,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 53, 0, 0))
        );
        assert_eq!(entries[0].inode, 99001);
    }

    #[test]
    fn parses_udp_entries_and_formats_unconn_state() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 77812 2 0000000000000000 0
";
        let entries = parse_tcp_reader(Cursor::new(sample), "udp", parse_ipv4_endpoint)
            .expect("reader should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proto, "udp");
        assert_eq!(
            display_state_for_proto(entries[0].proto, entries[0].state),
            "UNCONN"
        );
        assert_eq!(entries[0].inode, 77812);
    }

    #[test]
    fn parses_udp6_entries_and_formats_unconn_state() {
        // `::1` port `022B` = 555, state `07` -> `UNCONN` for UDP/UDP6 sockets.
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000001000000:022B 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 88210 2 0000000000000000 0
";
        let entries = parse_tcp_reader(Cursor::new(sample), "udp6", parse_ipv6_endpoint)
            .expect("reader should succeed");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proto, "udp6");
        assert_eq!(
            entries[0].local_addr,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 555, 0, 0))
        );
        assert_eq!(
            display_state_for_proto(entries[0].proto, entries[0].state),
            "UNCONN"
        );
        assert_eq!(entries[0].inode, 88210);
    }

    #[test]
    fn formats_ipv4_mapped_ipv6_as_ipv4_address_and_port() {
        let mapped: SocketAddr = "[::ffff:192.168.1.42]:8443".parse().unwrap();
        assert_eq!(format_socket_addr(mapped), "192.168.1.42:8443");

        let mapped_unspecified: SocketAddr = "[::ffff:0.0.0.0]:80".parse().unwrap();
        assert_eq!(format_socket_addr(mapped_unspecified), "0.0.0.0:80");
    }

    // Build a socket fixture with the given local and remote endpoints.
    fn socket_between(local: &str, remote: &str) -> SocketEntry {
        SocketEntry {
            proto: "tcp6",
            local_addr: local.parse().unwrap(),
            remote_addr: remote.parse().unwrap(),
            state: TcpState::Established,
            uid: Some(0),
            inode: 1,
            tx_queue: 0,
            rx_queue: 0,
            unix: None,
            traffic: None,
            remote_host: None,
        }
    }

    #[test]
    fn address_column_fits_widest_endpoint_within_limits() {
        // No sockets, or IPv4 only: keep the original 22-character column.
        assert_eq!(address_column_width(&[]), MIN_ADDR_WIDTH);
        let ipv4 = socket_between("192.168.2.5:58746", "146.75.1.91:443");
        assert_eq!(address_column_width(&[ipv4]), MIN_ADDR_WIDTH);

        // A typical IPv6 endpoint (30 characters) widens the column to fit it exactly.
        let ipv6 = socket_between("[2a00:1450:4009:81f::200e]:443", "[::]:0");
        assert_eq!(address_column_width(&[ipv6]), 30);

        // IPv4-mapped IPv6 is displayed as IPv4, so it does not widen the column.
        let mapped = socket_between("[::ffff:192.168.1.42]:8443", "[::ffff:10.0.0.15]:51514");
        assert_eq!(address_column_width(&[mapped]), MIN_ADDR_WIDTH);

        // The longest possible endpoint is exactly the maximum.
        let longest = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
        assert_eq!(longest.len(), MAX_ADDR_WIDTH);
        let widest = socket_between("[::1]:22", longest);
        assert_eq!(address_column_width(&[widest]), MAX_ADDR_WIDTH);
    }

    #[test]
    fn preserves_native_ipv6_and_ipv4_addresses() {
        let loopback_v6: SocketAddr = "[::1]:22".parse().unwrap();
        assert_eq!(format_socket_addr(loopback_v6), "[::1]:22");

        let global_v6: SocketAddr = "[2001:db8::10]:443".parse().unwrap();
        assert_eq!(format_socket_addr(global_v6), "[2001:db8::10]:443");

        let ipv4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(format_socket_addr(ipv4), "127.0.0.1:8080");
    }

    #[test]
    fn parses_unix_sockets_from_proc_net_unix() {
        let data = "Num       RefCount Protocol Flags    Type St Inode Path\n\
0000000000000000: 00000002 00000000 00010000 0001 01 20112 /run/user/1000/bus\n\
0000000000000000: 00000003 00000000 00000000 0001 03   812\n\
0000000000000000: 00000002 00000000 00000000 0002 01 105664 @/tmp/.X11-unix/X0\n\
0000000000000000: 00000002 00000000 00000000 0005 02 777 /tmp/my socket\n\
0000000000000000: 00000002 00000000 00000000 0001 04 778 /run/a\n\
garbage line\n";
        let path = std::env::temp_dir().join(format!("sockettop-unix-{}", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let entries = parse_proc_net_unix(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(entries.len(), 5, "the garbage line is skipped");

        let summary: Vec<(&str, &str, Option<&str>, u64)> = entries
            .iter()
            .map(|e| {
                let unix = e.unix.as_ref().unwrap();
                (
                    unix.kind.as_str(),
                    display_state_for_proto(e.proto, e.state),
                    unix.path.as_deref(),
                    e.inode,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                // The listening flag wins over the socket state.
                ("stream", "LISTEN", Some("/run/user/1000/bus"), 20112),
                // Unnamed, with the inode padded by spaces.
                ("stream", "CONNECTED", None, 812),
                // Abstract names keep the kernel's `@`.
                ("dgram", "UNCONN", Some("@/tmp/.X11-unix/X0"), 105664),
                // Paths may contain spaces.
                ("seqpacket", "CONNECTING", Some("/tmp/my socket"), 777),
                ("stream", "DISCONNECTING", Some("/run/a"), 778),
            ]
        );
        assert!(entries.iter().all(|e| e.proto == "unix" && e.uid.is_none()));
        // Unix sockets don't widen the address columns.
        assert_eq!(address_column_width(&entries), MIN_ADDR_WIDTH);
    }

    #[test]
    fn odd_bytes_in_a_unix_path_spoil_only_that_path() {
        // Any user can bind a socket at a path that isn't UTF-8 or holds terminal commands.
        let mut data = b"Num       RefCount Protocol Flags    Type St Inode Path\n".to_vec();
        data.extend_from_slice(
            b"0000000000000000: 00000002 00000000 00010000 0001 01 501 /tmp/bad-\xff-name\n",
        );
        data.extend_from_slice(
            b"0000000000000000: 00000002 00000000 00010000 0001 01 502 /tmp/ev\x1b[2Jil\n",
        );
        data.extend_from_slice(
            b"0000000000000000: 00000002 00000000 00010000 0001 01 503 /run/fine\n",
        );
        let path = std::env::temp_dir().join(format!("sockettop-unix-bad-{}", std::process::id()));
        std::fs::write(&path, &data).unwrap();
        let entries = parse_proc_net_unix(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let paths: Vec<_> = entries
            .iter()
            .map(|e| e.unix.as_ref().unwrap().path.clone().unwrap())
            .collect();
        assert_eq!(
            paths,
            ["/tmp/bad-\u{fffd}-name", "/tmp/ev\\x1b[2Jil", "/run/fine"]
        );
    }
}
