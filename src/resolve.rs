//! Host names for remote addresses (reverse DNS), looked up only when asked for (`r`,
//! `--resolve`): each lookup sends the address to the system's DNS server.
//!
//! Lookups run on a few background threads so the table never waits for the network; each
//! address is looked up once per run, and its answer (or the lack of one) is cached.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Lookups that may run at once: enough that one slow address doesn't hold up the rest.
const WORKERS: usize = 4;

/// Looks up host names in the background and remembers them.
pub struct Resolver {
    /// Answers so far: `None` when an address has no name.
    names: HashMap<IpAddr, Option<String>>,
    /// Addresses sent to the workers and not answered yet.
    pending: HashSet<IpAddr>,
    requests: Sender<IpAddr>,
    answers: Receiver<(IpAddr, Option<String>)>,
}

impl Resolver {
    /// Starts the worker threads. They wait for addresses and end with the program.
    pub fn new() -> Self {
        Self::with_lookup(lookup)
    }

    /// A resolver using `lookup` for each address; tests pass a fake one.
    fn with_lookup(lookup: fn(IpAddr) -> Option<String>) -> Self {
        let (requests, queue) = channel::<IpAddr>();
        let (reply, answers) = channel();
        let queue = Arc::new(Mutex::new(queue));
        for _ in 0..WORKERS {
            let queue = Arc::clone(&queue);
            let reply = reply.clone();
            thread::spawn(move || {
                loop {
                    // Hold the lock only to take one address, not during the lookup.
                    let next = queue.lock().map(|q| q.recv());
                    let Ok(Ok(ip)) = next else { return };
                    if reply.send((ip, lookup(ip))).is_err() {
                        return;
                    }
                }
            });
        }
        Self {
            names: HashMap::new(),
            pending: HashSet::new(),
            requests,
            answers,
        }
    }

    /// Takes in the answers that have arrived. Returns `true` when there were any, so the
    /// caller knows to redraw.
    pub fn collect(&mut self) -> bool {
        let mut any = false;
        while let Ok((ip, name)) = self.answers.try_recv() {
            self.pending.remove(&ip);
            self.names.insert(ip, name);
            any = true;
        }
        any
    }

    /// The name of `ip` when known. Otherwise starts a lookup (once) and returns `None`; the
    /// name shows up after a later [`Resolver::collect`].
    pub fn name(&mut self, ip: IpAddr) -> Option<&str> {
        if !worth_resolving(ip) {
            return None;
        }
        if !self.names.contains_key(&ip) && self.pending.insert(ip) {
            let _ = self.requests.send(ip);
        }
        self.names.get(&ip)?.as_deref()
    }

    /// The name of `ip` if it has been looked up already; never starts a lookup.
    #[cfg(test)]
    fn cached(&self, ip: IpAddr) -> Option<&str> {
        self.names.get(&ip)?.as_deref()
    }

    /// Looks up every address in `ips` and waits for the answers, at most `timeout` in all:
    /// for `--once` and `--json`, which print once.
    pub fn resolve_all(&mut self, ips: impl IntoIterator<Item = IpAddr>, timeout: Duration) {
        for ip in ips {
            self.name(ip);
        }
        let deadline = Instant::now() + timeout;
        while !self.pending.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.answers.recv_timeout(left) {
                Ok((ip, name)) => {
                    self.pending.remove(&ip);
                    self.names.insert(ip, name);
                }
                Err(_) => break,
            }
        }
    }

    /// `true` while lookups are still out, so the caller can check back sooner.
    pub fn waiting(&self) -> bool {
        !self.pending.is_empty()
    }
}

/// `false` for addresses that never have a useful name: the "any" address and loopback.
fn worth_resolving(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback())
}

/// One reverse lookup through the system resolver (`getnameinfo`, which follows
/// `/etc/hosts` and `/etc/nsswitch.conf` like every other program).
fn lookup(ip: IpAddr) -> Option<String> {
    let addr = SocketAddr::new(ip, 0);
    // SAFETY: plain-data socket address structs, filled in below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sockaddr_storage` is large enough and suitably aligned for any address.
            unsafe { std::ptr::write((&raw mut storage).cast(), sin) };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: as above.
            unsafe { std::ptr::write((&raw mut storage).cast(), sin6) };
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];
    // SAFETY: `storage` holds a valid address of `len` bytes and `host` is writable for its
    // full length; `NI_NAMEREQD` makes it fail instead of returning the address as text.
    let status = unsafe {
        libc::getnameinfo(
            (&raw const storage).cast(),
            len as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if status != 0 {
        return None;
    }
    // On success `host` holds a NUL-terminated name; read it without trusting that blindly.
    let bytes: Vec<u8> = host
        .iter()
        .map(|&c| c as u8)
        .take_while(|&b| b != 0)
        .collect();
    let name = String::from_utf8(bytes).ok()?;
    let name = name.trim_end_matches('.');
    // The answer comes from whoever runs that address's DNS: show only real host names.
    crate::text::is_host_name(name).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(ip: IpAddr) -> Option<String> {
        match ip.to_string().as_str() {
            "140.82.112.25" => Some("lb-140-82-112-25.github.com".to_string()),
            "192.0.2.1" => {
                thread::sleep(Duration::from_millis(50));
                Some("slow.example".to_string())
            }
            _ => None,
        }
    }

    #[test]
    fn looks_up_in_the_background_and_caches() {
        let mut resolver = Resolver::with_lookup(fake);
        let github: IpAddr = "140.82.112.25".parse().unwrap();
        let unnamed: IpAddr = "203.0.113.9".parse().unwrap();
        // Not known yet: asking starts the lookup and returns nothing.
        assert_eq!(resolver.name(github), None);
        resolver.name(unnamed);
        resolver.resolve_all([], Duration::from_secs(2));
        assert!(resolver.pending.is_empty());
        assert_eq!(resolver.name(github), Some("lb-140-82-112-25.github.com"));
        assert_eq!(resolver.cached(unnamed), None);
        assert!(resolver.names.contains_key(&unnamed));
        // Loopback and "any" are never sent out.
        assert_eq!(resolver.name("127.0.0.1".parse().unwrap()), None);
        assert_eq!(resolver.name("::".parse().unwrap()), None);
        assert!(resolver.pending.is_empty());
    }

    #[test]
    fn resolve_all_waits_at_most_the_timeout() {
        let mut resolver = Resolver::with_lookup(fake);
        let slow: IpAddr = "192.0.2.1".parse().unwrap();
        resolver.resolve_all([slow], Duration::from_millis(1));
        assert_eq!(resolver.cached(slow), None);
        resolver.resolve_all([slow], Duration::from_secs(2));
        assert_eq!(resolver.cached(slow), Some("slow.example"));
    }
}
