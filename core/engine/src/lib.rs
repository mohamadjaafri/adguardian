//! AdGuardian filter engine core.
//!
//! Local-first domain matching: a domain is blocked when it (or a parent
//! domain of it) appears in the blocklist, unless it is on the allowlist.
//! The allowlist always wins. Matching is case-insensitive and ignores a
//! single trailing dot. No network access, no telemetry, no persistence
//! beyond the in-memory rule sets held by the caller.
//!
//! [`dns`] adds the tunnel-facing layer: parse one DNS query and decide
//! whether to answer it locally (blocked), forward it, or drop it.

pub mod dns;
pub mod ffi;

use std::collections::HashSet;

/// Normalise a domain for matching: lowercase, strip whitespace and one
/// trailing dot. Returns `None` for an empty result.
fn normalise(domain: &str) -> Option<String> {
    let d = domain.trim().to_ascii_lowercase();
    let d = d.strip_suffix('.').unwrap_or(&d);
    if d.is_empty() {
        None
    } else {
        Some(d.to_string())
    }
}

/// The filter engine: in-memory blocklist + allowlist.
#[derive(Debug, Default)]
pub struct FilterEngine {
    blocklist: HashSet<String>,
    allowlist: HashSet<String>,
}

impl FilterEngine {
    /// Create an empty engine (nothing blocked).
    pub fn new() -> Self {
        Self::default()
    }

    /// Load blocklist rules. Each rule is a domain (one per line in files);
    /// lines starting with `#` and empty lines are ignored.
    /// Returns the number of rules actually added.
    pub fn load_rules(&mut self, rules: Vec<String>) -> usize {
        let mut added = 0;
        for rule in rules {
            let rule = rule.trim();
            if rule.is_empty() || rule.starts_with('#') {
                continue;
            }
            if let Some(domain) = normalise(rule) {
                if self.blocklist.insert(domain) {
                    added += 1;
                }
            }
        }
        added
    }

    /// Load blocklist rules from newline-separated text.
    pub fn load_rules_from_text(&mut self, text: &str) -> usize {
        self.load_rules(text.lines().map(str::to_string).collect())
    }

    /// Add a domain to the allowlist. The allowlist always wins over the
    /// blocklist, including for subdomains of an allowlisted domain.
    pub fn add_to_allowlist(&mut self, domain: &str) -> bool {
        match normalise(domain) {
            Some(d) => self.allowlist.insert(d),
            None => false,
        }
    }

    /// Remove a domain from the allowlist. Returns true if it was present.
    pub fn remove_from_allowlist(&mut self, domain: &str) -> bool {
        match normalise(domain) {
            Some(d) => self.allowlist.remove(&d),
            None => false,
        }
    }

    /// Remove a domain from the blocklist. Returns true if it was present.
    pub fn remove_from_blocklist(&mut self, domain: &str) -> bool {
        match normalise(domain) {
            Some(d) => self.blocklist.remove(&d),
            None => false,
        }
    }

    /// Number of blocked domains currently loaded.
    pub fn blocklist_len(&self) -> usize {
        self.blocklist.len()
    }

    /// Number of allowlisted domains currently loaded.
    pub fn allowlist_len(&self) -> usize {
        self.allowlist.len()
    }

    /// Decide whether `domain` should be blocked.
    ///
    /// A domain matches a rule when it equals the rule or is a subdomain
    /// of it (e.g. `ads.example.com` matches rule `example.com`).
    /// The allowlist is checked first and wins.
    pub fn should_block(&self, domain: &str) -> bool {
        let Some(normalised) = normalise(domain) else {
            return false;
        };
        if self.matches(&self.allowlist, &normalised) {
            return false;
        }
        self.matches(&self.blocklist, &normalised)
    }

    /// True when `domain` equals a rule in `rules` or is a subdomain of one.
    fn matches(&self, rules: &HashSet<String>, domain: &str) -> bool {
        let mut current = domain;
        loop {
            if rules.contains(current) {
                return true;
            }
            match current.find('.') {
                Some(idx) => current = &current[idx + 1..],
                None => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_with(rules: &[&str]) -> FilterEngine {
        let mut e = FilterEngine::new();
        e.load_rules(rules.iter().map(|s| s.to_string()).collect());
        e
    }

    #[test]
    fn empty_engine_blocks_nothing() {
        let e = FilterEngine::new();
        assert!(!e.should_block("ads.example.com"));
        assert!(!e.should_block("example.com"));
    }

    #[test]
    fn exact_domain_is_blocked() {
        let e = engine_with(&["ads.example.com"]);
        assert!(e.should_block("ads.example.com"));
        assert!(!e.should_block("example.com"));
    }

    #[test]
    fn subdomains_of_a_blocked_domain_are_blocked() {
        let e = engine_with(&["example.com"]);
        assert!(e.should_block("example.com"));
        assert!(e.should_block("ads.example.com"));
        assert!(e.should_block("deep.ads.example.com"));
        assert!(!e.should_block("notexample.com"));
        assert!(!e.should_block("example.org"));
    }

    #[test]
    fn matching_is_case_insensitive_and_ignores_trailing_dot() {
        let e = engine_with(&["Ads.Example.COM"]);
        assert!(e.should_block("ADS.EXAMPLE.COM"));
        assert!(e.should_block("ads.example.com."));
    }

    #[test]
    fn allowlist_wins_over_blocklist() {
        let mut e = engine_with(&["example.com"]);
        assert!(e.should_block("ads.example.com"));
        e.add_to_allowlist("ads.example.com");
        assert!(!e.should_block("ads.example.com"));
        // Other subdomains of the blocked domain are still blocked.
        assert!(e.should_block("other.example.com"));
    }

    #[test]
    fn allowlist_parent_covers_subdomains() {
        let mut e = engine_with(&["example.com"]);
        e.add_to_allowlist("example.com");
        assert!(!e.should_block("ads.example.com"));
        assert!(!e.should_block("example.com"));
    }

    #[test]
    fn comments_and_empty_lines_are_ignored() {
        let mut e = FilterEngine::new();
        let added = e.load_rules_from_text("# comment\n\nads.example.com\n  \n# another\n");
        assert_eq!(added, 1);
        assert_eq!(e.blocklist_len(), 1);
        assert!(e.should_block("ads.example.com"));
    }

    #[test]
    fn empty_or_invalid_domain_is_not_blocked() {
        let e = engine_with(&["example.com"]);
        assert!(!e.should_block(""));
        assert!(!e.should_block("   "));
        assert!(!e.should_block("."));
    }

    #[test]
    fn remove_from_lists_works() {
        let mut e = engine_with(&["example.com"]);
        assert!(e.remove_from_blocklist("example.com"));
        assert!(!e.should_block("example.com"));
        assert!(!e.remove_from_blocklist("example.com"));
        e.add_to_allowlist("example.com");
        assert_eq!(e.allowlist_len(), 1);
        assert!(e.remove_from_allowlist("example.com"));
        assert_eq!(e.allowlist_len(), 0);
    }

    #[test]
    fn duplicate_rules_are_counted_once() {
        let mut e = FilterEngine::new();
        let added = e.load_rules(vec![
            "example.com".to_string(),
            "example.com".to_string(),
            "EXAMPLE.COM".to_string(),
        ]);
        assert_eq!(added, 1);
        assert_eq!(e.blocklist_len(), 1);
    }
}
