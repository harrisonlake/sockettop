//! Per-socket details from the kernel's netlink socket-diagnostics interface (`sock_diag`, the
//! one `ss` uses): TCP byte counters, round-trip time and retransmits, and the peer of each
//! connected Unix socket. `/proc/net` has none of these.
//!
//! Normal users may read this for every socket, so no `sudo` is needed. When the interface is
//! missing (some containers), the maps are just empty.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Instant;

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_HDRLEN: usize = 16;

/// `inet_diag_msg`: the fixed part of each TCP reply, before its attributes.
const INET_DIAG_MSG_LEN: usize = 72;
const INET_DIAG_MSG_INODE: usize = 68;
/// The attribute carrying `struct tcp_info`, and the request bit that asks for it.
const INET_DIAG_INFO: u16 = 2;

/// Offsets into `struct tcp_info` (linux/tcp.h). The byte counters arrived in Linux 4.1/4.2;
/// a shorter struct from an older kernel just gives no counters.
const TCPI_RTT: usize = 68;
const TCPI_TOTAL_RETRANS: usize = 100;
const TCPI_BYTES_ACKED: usize = 120;
const TCPI_BYTES_RECEIVED: usize = 128;
/// Data bytes sent, retransmissions included (Linux 4.19); older kernels fall back to
/// `tcpi_bytes_acked`, which also counts the opening SYN on the side that connected.
const TCPI_BYTES_SENT: usize = 200;

/// `unix_diag_msg`, and the request bit and attribute for the peer's inode.
const UNIX_DIAG_MSG_LEN: usize = 16;
const UDIAG_SHOW_PEER: u32 = 0x4;
const UNIX_DIAG_PEER: u16 = 2;

/// What the kernel reports for one TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpStats {
    /// Data bytes sent, retransmissions included.
    pub bytes_sent: u64,
    /// Bytes received.
    pub bytes_received: u64,
    /// Smoothed round-trip time, in microseconds.
    pub rtt_us: u32,
    /// Segments retransmitted over the connection's life.
    pub retransmits: u32,
}

/// Download and upload speed of a connection, in bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Rate {
    pub down: f64,
    pub up: f64,
}

/// A TCP connection's counters, and its speed once it has been seen twice.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Traffic {
    pub stats: TcpStats,
    /// `None` on the first snapshot that includes the connection: a speed needs two samples.
    pub rate: Option<Rate>,
}

/// Turns successive counter snapshots into speeds.
#[derive(Debug, Default)]
pub struct TrafficMeter {
    last: HashMap<u64, TcpStats>,
    last_at: Option<Instant>,
}

impl TrafficMeter {
    /// Records `stats` taken at `now` and returns each connection's traffic: its counters, and
    /// its speed since the previous call when it was there too.
    pub fn update(&mut self, stats: HashMap<u64, TcpStats>, now: Instant) -> HashMap<u64, Traffic> {
        let elapsed = self
            .last_at
            .map(|then| now.duration_since(then).as_secs_f64())
            .filter(|secs| *secs > 0.0);
        let traffic = stats
            .iter()
            .map(|(&inode, &now_stats)| {
                let rate = elapsed.and_then(|secs| {
                    let before = self.last.get(&inode)?;
                    // Counters only grow; a smaller one means the inode was reused.
                    let grew = |now: u64, then: u64| now.checked_sub(then).map(|d| d as f64 / secs);
                    Some(Rate {
                        down: grew(now_stats.bytes_received, before.bytes_received)?,
                        up: grew(now_stats.bytes_sent, before.bytes_sent)?,
                    })
                });
                (
                    inode,
                    Traffic {
                        stats: now_stats,
                        rate,
                    },
                )
            })
            .collect();
        self.last = stats;
        self.last_at = Some(now);
        traffic
    }
}

/// TCP statistics for every TCP socket, IPv4 and IPv6, by inode. Sockets without a full
/// `tcp_info` (TIME-WAIT, which the kernel keeps without a socket) are left out.
pub fn tcp_stats() -> HashMap<u64, TcpStats> {
    let mut stats = HashMap::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let request = inet_request(family as u8);
        // Errors leave the map as far as it got: traffic is extra information, never fatal.
        let _ = dump(&request, |payload| {
            if let Some((inode, info)) = parse_inet_reply(payload) {
                stats.insert(inode, info);
            }
        });
    }
    stats
}

/// The inode of the other end of each connected Unix socket, by inode.
pub fn unix_peers() -> HashMap<u64, u64> {
    let mut peers = HashMap::new();
    let _ = dump(&unix_request(), |payload| {
        if let Some((inode, peer)) = parse_unix_reply(payload) {
            peers.insert(inode, peer);
        }
    });
    peers
}

/// `nlmsghdr` + `inet_diag_req_v2` asking for every TCP socket of `family` with its `tcp_info`.
fn inet_request(family: u8) -> Vec<u8> {
    let mut body = vec![0u8; 56];
    body[0] = family;
    body[1] = libc::IPPROTO_TCP as u8;
    body[2] = 1 << (INET_DIAG_INFO - 1);
    body[4..8].copy_from_slice(&u32::MAX.to_ne_bytes()); // every state
    with_header(&body)
}

/// `nlmsghdr` + `unix_diag_req` asking for every Unix socket with its peer.
fn unix_request() -> Vec<u8> {
    let mut body = vec![0u8; 24];
    body[0] = libc::AF_UNIX as u8;
    body[4..8].copy_from_slice(&u32::MAX.to_ne_bytes()); // every state
    body[12..16].copy_from_slice(&UDIAG_SHOW_PEER.to_ne_bytes());
    with_header(&body)
}

fn with_header(body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + body.len());
    msg.extend_from_slice(&((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // sequence number
    msg.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel fills it in
    msg.extend_from_slice(body);
    msg
}

/// Sends one dump request and calls `each` with the payload of every reply message.
fn dump(request: &[u8], mut each: impl FnMut(&[u8])) -> io::Result<()> {
    // SAFETY: plain syscall; the returned descriptor is owned and closed by `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    // Never wait more than a second for the kernel: a stuck reply would otherwise freeze the
    // whole view. Traffic is simply missing for that refresh.
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: `timeout` is a valid `timeval` for the length given, and `fd` is open.
    let set = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `sockaddr_nl` is plain data; all zeroes is a valid value.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    loop {
        // SAFETY: the buffer and address are valid for the lengths given.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&raw const kernel).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: `buf` is valid for writes of its whole length.
        let len = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if len < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if len == 0 {
            return Ok(());
        }
        let mut rest = &buf[..len as usize];
        while rest.len() >= NLMSG_HDRLEN {
            let msg_len = read_u32(rest, 0) as usize;
            let msg_type = u16::from_ne_bytes([rest[4], rest[5]]);
            if msg_len < NLMSG_HDRLEN || msg_len > rest.len() {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            match msg_type {
                NLMSG_DONE => return Ok(()),
                NLMSG_ERROR => return Err(io::Error::from(io::ErrorKind::Unsupported)),
                _ => each(&rest[NLMSG_HDRLEN..msg_len]),
            }
            rest = &rest[align4(msg_len).min(rest.len())..];
        }
    }
}

/// Reads an `inet_diag_msg` reply: the inode, and `tcp_info` from its attributes.
fn parse_inet_reply(payload: &[u8]) -> Option<(u64, TcpStats)> {
    if payload.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    let inode = u64::from(read_u32(payload, INET_DIAG_MSG_INODE));
    let info = attributes(&payload[INET_DIAG_MSG_LEN..])
        .find(|&(kind, _)| kind == INET_DIAG_INFO)?
        .1;
    if inode == 0 || info.len() < TCPI_BYTES_RECEIVED + 8 {
        return None;
    }
    Some((
        inode,
        TcpStats {
            bytes_sent: if info.len() >= TCPI_BYTES_SENT + 8 {
                read_u64(info, TCPI_BYTES_SENT)
            } else {
                read_u64(info, TCPI_BYTES_ACKED)
            },
            bytes_received: read_u64(info, TCPI_BYTES_RECEIVED),
            rtt_us: read_u32(info, TCPI_RTT),
            retransmits: read_u32(info, TCPI_TOTAL_RETRANS),
        },
    ))
}

/// Reads a `unix_diag_msg` reply: the inode and, when connected, its peer's inode.
fn parse_unix_reply(payload: &[u8]) -> Option<(u64, u64)> {
    if payload.len() < UNIX_DIAG_MSG_LEN {
        return None;
    }
    let inode = u64::from(read_u32(payload, 4));
    let peer = attributes(&payload[UNIX_DIAG_MSG_LEN..])
        .find(|&(kind, data)| kind == UNIX_DIAG_PEER && data.len() >= 4)?
        .1;
    let peer = u64::from(read_u32(peer, 0));
    (inode != 0 && peer != 0).then_some((inode, peer))
}

/// The `rtattr` attributes in `data`: `(type, value)` pairs.
fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        let kind = u16::from_ne_bytes([data[2], data[3]]);
        if len < 4 || len > data.len() {
            return None;
        }
        let value = &data[4..len];
        data = &data[align4(len).min(data.len())..];
        Some((kind, value))
    })
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn read_u32(data: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(data[at..at + 4].try_into().unwrap())
}

fn read_u64(data: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(data[at..at + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(align4(out.len()), 0);
        out
    }

    #[test]
    fn reads_tcp_info_from_an_inet_reply() {
        let mut msg = vec![0u8; INET_DIAG_MSG_LEN];
        msg[INET_DIAG_MSG_INODE..INET_DIAG_MSG_INODE + 4].copy_from_slice(&4242u32.to_ne_bytes());
        let mut info = vec![0u8; 232];
        info[TCPI_RTT..TCPI_RTT + 4].copy_from_slice(&12_500u32.to_ne_bytes());
        info[TCPI_TOTAL_RETRANS..TCPI_TOTAL_RETRANS + 4].copy_from_slice(&3u32.to_ne_bytes());
        info[TCPI_BYTES_SENT..TCPI_BYTES_SENT + 8].copy_from_slice(&1_000u64.to_ne_bytes());
        info[TCPI_BYTES_RECEIVED..TCPI_BYTES_RECEIVED + 8]
            .copy_from_slice(&5_000_000u64.to_ne_bytes());
        // An unrelated attribute first, as the kernel may send several.
        msg.extend(attr(1, &[7, 0, 0, 0, 0, 0]));
        msg.extend(attr(INET_DIAG_INFO, &info));

        let (inode, stats) = parse_inet_reply(&msg).unwrap();
        assert_eq!(inode, 4242);
        assert_eq!(
            stats,
            TcpStats {
                bytes_sent: 1_000,
                bytes_received: 5_000_000,
                rtt_us: 12_500,
                retransmits: 3,
            }
        );
        // TIME-WAIT replies come without tcp_info.
        assert_eq!(parse_inet_reply(&msg[..INET_DIAG_MSG_LEN]), None);
    }

    #[test]
    fn reads_the_peer_from_a_unix_reply() {
        let mut msg = vec![0u8; UNIX_DIAG_MSG_LEN];
        msg[4..8].copy_from_slice(&100u32.to_ne_bytes());
        msg.extend(attr(UNIX_DIAG_PEER, &200u32.to_ne_bytes()));
        assert_eq!(parse_unix_reply(&msg), Some((100, 200)));
        // A listening socket has no peer.
        assert_eq!(parse_unix_reply(&msg[..UNIX_DIAG_MSG_LEN]), None);
    }

    #[test]
    fn meter_turns_counters_into_speeds() {
        let stats = |down, up| TcpStats {
            bytes_sent: up,
            bytes_received: down,
            ..TcpStats::default()
        };
        let start = Instant::now();
        let mut meter = TrafficMeter::default();
        // First sample: counters, but no speed yet.
        let first = meter.update(HashMap::from([(1, stats(1_000, 100))]), start);
        assert_eq!(first[&1].rate, None);
        assert_eq!(first[&1].stats.bytes_received, 1_000);

        // Two seconds later: 4000 more down, 1000 more up. A new connection has no speed yet,
        // and a reused inode whose counters went backwards gets none either.
        let later = start + std::time::Duration::from_secs(2);
        let mut meter2 = TrafficMeter::default();
        meter2.update(
            HashMap::from([(1, stats(1_000, 100)), (3, stats(500, 500))]),
            start,
        );
        let second = meter2.update(
            HashMap::from([
                (1, stats(5_000, 1_100)),
                (2, stats(10, 10)),
                (3, stats(5, 5)),
            ]),
            later,
        );
        assert_eq!(
            second[&1].rate,
            Some(Rate {
                down: 2_000.0,
                up: 500.0
            })
        );
        assert_eq!(second[&2].rate, None);
        assert_eq!(second[&3].rate, None);
    }

    #[test]
    fn builds_requests_with_the_right_lengths() {
        let inet = inet_request(libc::AF_INET as u8);
        assert_eq!(inet.len(), 72);
        assert_eq!(read_u32(&inet, 0), 72);
        assert_eq!(unix_request().len(), 40);
    }

    /// The inode of a socket this process owns, from `/proc/self/fd`.
    fn inode_of(fd: &impl AsRawFd) -> u64 {
        let link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        let link = link.to_string_lossy();
        link.trim_start_matches("socket:[")
            .trim_end_matches(']')
            .parse()
            .unwrap()
    }

    #[test]
    fn reads_live_counters_and_peers_from_the_kernel() {
        use std::io::{Read, Write};
        // A real loopback connection: 5000 bytes one way, 300 the other.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(&[7u8; 5_000]).unwrap();
        server.read_exact(&mut [0u8; 5_000]).unwrap();
        server.write_all(&[7u8; 300]).unwrap();
        client.read_exact(&mut [0u8; 300]).unwrap();

        let stats = tcp_stats();
        let ours = stats[&inode_of(&client)];
        assert_eq!(ours.bytes_sent, 5_000, "{ours:?}");
        assert_eq!(ours.bytes_received, 300, "{ours:?}");
        let theirs = stats[&inode_of(&server)];
        assert_eq!(
            (theirs.bytes_sent, theirs.bytes_received),
            (300, 5_000),
            "{theirs:?}"
        );

        // A connected Unix pair points at each other.
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let peers = unix_peers();
        assert_eq!(peers.get(&inode_of(&a)), Some(&inode_of(&b)));
        assert_eq!(peers.get(&inode_of(&b)), Some(&inode_of(&a)));
    }
}
