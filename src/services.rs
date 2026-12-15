//! Port and protocol names from `/etc/services` and `/etc/protocols`, such as `443` → `https`.
//!
//! Everything is read once at startup from the local files: no lookups leave the machine.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::RangeInclusive;

use crate::net_sockets::format_socket_addr;

/// Linux's default ephemeral port range, used when `/proc` can't be read.
const DEFAULT_EPHEMERAL: RangeInclusive<u16> = 32768..=60999;

/// Names for ports (TCP and UDP) and IP protocol numbers (raw sockets).
#[derive(Debug, Clone, Default)]
pub struct ServiceNames {
    tcp: HashMap<u16, String>,
    udp: HashMap<u16, String>,
    protocols: HashMap<u8, String>,
    /// Ports the kernel hands out for outgoing connections; never named, because whatever
    /// service is registered for such a port has nothing to do with the connection.
    ephemeral: Option<RangeInclusive<u16>>,
}

impl ServiceNames {
    /// Reads `/etc/services`, `/etc/protocols`, and the ephemeral port range. Missing files just
    /// mean fewer names.
    pub fn load() -> Self {
        let read = |path| std::fs::read_to_string(path).unwrap_or_default();
        Self::parse(
            &read("/etc/services"),
            &read("/etc/protocols"),
            &read("/proc/sys/net/ipv4/ip_local_port_range"),
        )
    }

    /// Builds the tables from the contents of the three files.
    pub fn parse(services: &str, protocols: &str, port_range: &str) -> Self {
        let mut names = Self::default();
        // `name  port/proto  [aliases]  [# comment]`; the first name listed for a port wins.
        for line in services.lines().map(strip_comment) {
            let mut fields = line.split_whitespace();
            let (Some(name), Some(port_proto)) = (fields.next(), fields.next()) else {
                continue;
            };
            let Some((port, proto)) = port_proto.split_once('/') else {
                continue;
            };
            let Ok(port) = port.parse::<u16>() else {
                continue;
            };
            let table = match proto {
                "tcp" => &mut names.tcp,
                "udp" => &mut names.udp,
                _ => continue,
            };
            table.entry(port).or_insert_with(|| name.to_string());
        }
        // `name  number  [aliases]  [# comment]`.
        for line in protocols.lines().map(strip_comment) {
            let mut fields = line.split_whitespace();
            if let (Some(name), Some(Ok(number))) =
                (fields.next(), fields.next().map(str::parse::<u8>))
            {
                names
                    .protocols
                    .entry(number)
                    .or_insert_with(|| name.to_string());
            }
        }
        let mut range = port_range.split_whitespace().map(str::parse::<u16>);
        names.ephemeral = match (range.next(), range.next()) {
            (Some(Ok(low)), Some(Ok(high))) => Some(low..=high),
            _ => Some(DEFAULT_EPHEMERAL),
        };
        names
    }

    /// The name for `port` of a `proto` socket (`tcp`, `udp6`, `raw`, ...), if it has one worth
    /// showing. For raw sockets the "port" is the IP protocol number, such as `58` for
    /// `ipv6-icmp`.
    pub fn name(&self, proto: &str, port: u16) -> Option<&str> {
        let table = match proto {
            // Protocol 0 means "none" (an unconnected remote end), not `hopopt`.
            "raw" | "raw6" if port == 0 => return None,
            "raw" | "raw6" => {
                return u8::try_from(port)
                    .ok()
                    .and_then(|n| self.protocols.get(&n))
                    .map(String::as_str);
            }
            "tcp" | "tcp6" => &self.tcp,
            "udp" | "udp6" => &self.udp,
            _ => return None,
        };
        if port == 0 || self.ephemeral.as_ref().is_some_and(|r| r.contains(&port)) {
            return None;
        }
        table.get(&port).map(String::as_str)
    }

    /// `addr` as shown in the table, with its port replaced by a name when it has one:
    /// `140.82.112.25:https`.
    pub fn format_addr(&self, proto: &str, addr: SocketAddr) -> String {
        let numeric = format_socket_addr(addr);
        match self.name(proto, addr.port()) {
            Some(name) => match numeric.rsplit_once(':') {
                Some((host, _)) => format!("{host}:{name}"),
                None => numeric,
            },
            None => numeric,
        }
    }
}

/// The system's names, read on first use and kept for the rest of the run.
pub fn system() -> &'static ServiceNames {
    static NAMES: std::sync::OnceLock<ServiceNames> = std::sync::OnceLock::new();
    NAMES.get_or_init(ServiceNames::load)
}

/// Formats `addr` with service names when `names` is set, and numerically otherwise.
pub fn format_addr(names: Option<&ServiceNames>, proto: &str, addr: SocketAddr) -> String {
    match names {
        Some(names) => names.format_addr(proto, addr),
        None => format_socket_addr(addr),
    }
}

/// `addr` as [`format_addr`] shows it, with the IP replaced by `host` when one is known:
/// `lb-140-82-112-25.github.com:https`.
pub fn format_endpoint(
    names: Option<&ServiceNames>,
    proto: &str,
    addr: SocketAddr,
    host: Option<&str>,
) -> String {
    let text = format_addr(names, proto, addr);
    match (host, text.rsplit_once(':')) {
        (Some(host), Some((_, port))) => format!("{host}:{port}"),
        _ => text,
    }
}

fn strip_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(before, _)| before)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICES: &str = "\
# Network services
ssh                22/tcp
ssh                22/udp
domain             53/tcp
domain             53/udp       # DNS
https             443/tcp       www-https
http-alt         8080/tcp       webcache
fake-ephemeral  44276/tcp
not-a-port        abc/tcp
";
    const PROTOCOLS: &str = "icmp 1 ICMP\nipv6-icmp 58 IPv6-ICMP # ICMP for IPv6\n";

    fn names() -> ServiceNames {
        ServiceNames::parse(SERVICES, PROTOCOLS, "32768\t60999\n")
    }

    #[test]
    fn names_well_known_ports_but_not_ephemeral_ones() {
        let names = names();
        assert_eq!(names.name("tcp", 443), Some("https"));
        assert_eq!(names.name("tcp6", 8080), Some("http-alt"));
        assert_eq!(names.name("udp", 53), Some("domain"));
        // Not registered for UDP, port 0, and ephemeral ports get no name.
        assert_eq!(names.name("udp", 443), None);
        assert_eq!(names.name("tcp", 0), None);
        assert_eq!(names.name("tcp", 44276), None);
        // Raw sockets name the IP protocol.
        assert_eq!(names.name("raw6", 58), Some("ipv6-icmp"));
        assert_eq!(names.name("raw", 1), Some("icmp"));
        assert_eq!(names.name("raw6", 0), None);
        assert_eq!(names.name("unix", 22), None);
    }

    #[test]
    fn formats_addresses_with_names() {
        let names = names();
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            names.format_addr("tcp", addr("140.82.112.25:443")),
            "140.82.112.25:https"
        );
        assert_eq!(
            names.format_addr("tcp6", addr("[::ffff:127.0.0.1]:8080")),
            "127.0.0.1:http-alt"
        );
        assert_eq!(names.format_addr("udp6", addr("[::]:53")), "[::]:domain");
        assert_eq!(
            names.format_addr("tcp", addr("192.168.2.102:44276")),
            "192.168.2.102:44276"
        );
        assert_eq!(
            format_addr(None, "tcp", addr("140.82.112.25:443")),
            "140.82.112.25:443"
        );
    }

    #[test]
    fn missing_files_give_no_names() {
        let names = ServiceNames::parse("", "", "");
        assert_eq!(names.name("tcp", 443), None);
        assert_eq!(names.ephemeral, Some(DEFAULT_EPHEMERAL));
    }

    #[test]
    fn endpoints_show_host_names_with_the_port() {
        let names = names();
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            format_endpoint(
                Some(&names),
                "tcp",
                addr("140.82.112.25:443"),
                Some("lb.github.com")
            ),
            "lb.github.com:https"
        );
        assert_eq!(
            format_endpoint(None, "tcp6", addr("[2001:db8::1]:443"), Some("v6.example")),
            "v6.example:443"
        );
        assert_eq!(
            format_endpoint(None, "tcp", addr("140.82.112.25:443"), None),
            "140.82.112.25:443"
        );
    }
}
