
use crate::fxhash::FxHashSet;
use std::sync::OnceLock;

const PGL_LIST: &str = include_str!("pgl_domains.txt");

struct Blocklist {
    domains: FxHashSet<&'static str>,
    has_single_label: bool,
    max_len: usize,
}

fn blocklist() -> &'static Blocklist {
    static BLOCKLIST: OnceLock<Blocklist> = OnceLock::new();
    BLOCKLIST.get_or_init(|| {
        let mut domains = FxHashSet::with_capacity_and_hasher(4000, Default::default());
        let mut has_single_label = false;
        let mut max_len = 0usize;
        for line in PGL_LIST.lines() {
            let domain = line.trim();
            if !domain.is_empty() && !domain.starts_with('#') {
                if !domain.contains('.') {
                    has_single_label = true;
                }
                max_len = max_len.max(domain.len());
                domains.insert(domain);
            }
        }
        for domain in EXTRA_DOMAINS {
            if !domain.contains('.') {
                has_single_label = true;
            }
            max_len = max_len.max(domain.len());
            domains.insert(*domain);
        }
        Blocklist {
            domains,
            has_single_label,
            max_len,
        }
    })
}

#[inline]
fn is_blocked_lower(bl: &Blocklist, host: &str) -> bool {
    let mut next_dot = host.find('.');
    if next_dot.is_none() && !bl.has_single_label {
        return false;
    }

    if host.len() <= bl.max_len && bl.domains.contains(host) {
        return true;
    }

    let mut domain = host;
    while let Some(pos) = next_dot {
        domain = &domain[pos + 1..];
        next_dot = domain.find('.');
        if next_dot.is_none() && !bl.has_single_label {
            break;
        }
        if domain.len() <= bl.max_len && bl.domains.contains(domain) {
            return true;
        }
    }

    false
}

pub fn is_blocked(host: &str) -> bool {
    let bl = blocklist();
    if host.bytes().all(|b| !b.is_ascii_uppercase()) {
        return is_blocked_lower(bl, host);
    }
    if host.is_ascii() && host.len() <= 256 {
        let mut buf = [0u8; 256];
        for (dst, &src) in buf.iter_mut().zip(host.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(&buf[..host.len()]) {
            return is_blocked_lower(bl, lower);
        }
    }
    let lower = host.to_ascii_lowercase();
    is_blocked_lower(bl, &lower)
}

static EXTRA_DOMAINS: &[&str] = &[];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_match() {
        assert!(is_blocked("google-analytics.com"));
        assert!(is_blocked("doubleclick.net"));
    }

    #[test]
    fn test_subdomain_match() {
        assert!(is_blocked("www.google-analytics.com"));
        assert!(is_blocked("ssl.google-analytics.com"));
    }

    #[test]
    fn test_not_blocked() {
        assert!(!is_blocked("google.com"));
        assert!(!is_blocked("example.com"));
        assert!(!is_blocked("github.com"));
    }

    #[test]
    fn test_pgl_domains() {
        assert!(is_blocked("adnxs.com"));
        assert!(is_blocked("criteo.com"));
    }

    #[test]
    fn test_blocklist_size() {
        assert!(blocklist().domains.len() > 3500);
    }

    #[test]
    fn test_case_insensitive_ascii_zero_alloc_lookup() {
        assert!(is_blocked("GOOGLE-ANALYTICS.COM"));
        assert!(is_blocked("Sub.DoubleClick.Net"));
        assert!(!is_blocked("Example.COM"));
    }
}
