//! Minimal DNS handling for the AdGuardian tunnel.
//!
//! This module does **no networking**. It only parses a single DNS query
//! packet and decides what the tunnel should do with it:
//!
//! * blocked `A` / `AAAA` query -> answer locally with `0.0.0.0` / `::`
//!   (TTL 60), so the ad domain never resolves;
//! * anything else that parses cleanly -> forward to an upstream resolver;
//! * malformed packet -> drop it, never forward it.
//!
//! Intended wiring (not implemented here, needs macOS/Xcode):
//! `NEPacketTunnelProvider` reads packets from the tunnel interface,
//! calls [`decide`] for UDP destination port 53, writes a
//! [`DnsDecision::Blocked`] response back into the tunnel, forwards
//! [`DnsDecision::Forward`] queries to an upstream resolver such as
//! `1.1.1.1`, and drops [`DnsDecision::Drop`] packets.
//!
//! Only the first question is handled (`QDCOUNT == 1`); multi-question
//! queries are dropped, as resolvers do not use them in practice.

use crate::FilterEngine;

/// What the tunnel should do with one DNS query packet.
#[derive(Debug, PartialEq, Eq)]
pub enum DnsDecision {
    /// Send the query unchanged to the upstream resolver.
    Forward,
    /// Send these response bytes back to the client instead of resolving.
    Blocked(Vec<u8>),
    /// Discard the packet: it is malformed.
    Drop,
}

/// Decide what to do with one raw DNS query packet.
pub fn decide(packet: &[u8], engine: &FilterEngine) -> DnsDecision {
    let Some((domain, qtype, qclass, question_end)) = parse_query(packet) else {
        return DnsDecision::Drop;
    };
    if qclass != 1 {
        return DnsDecision::Forward;
    }
    match qtype {
        1 | 28 => {}
        _ => return DnsDecision::Forward,
    }
    if !engine.should_block(&domain) {
        return DnsDecision::Forward;
    }
    DnsDecision::Blocked(build_blocked_response(packet, question_end, qtype))
}

/// Parse a DNS query: returns (domain, qtype, qclass, end of question).
fn parse_query(packet: &[u8]) -> Option<(String, u16, u16, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Must be a query (QR=0), standard query (opcode 0), exactly 1 question.
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        return None;
    }
    if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return None;
    }
    // No answers / authority / additional records in a query we handle.
    if u16::from_be_bytes([packet[6], packet[7]]) != 0
        || u16::from_be_bytes([packet[8], packet[9]]) != 0
    {
        return None;
    }

    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // Compression pointers (0xC0..) must not appear in a query name.
        if len & 0xC0 != 0 {
            return None;
        }
        if len > 63 || pos + 1 + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + len]).ok()?;
        if label.is_empty()
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        labels.push(label.to_string());
        pos += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
    if labels.is_empty() || pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    Some((labels.join("."), qtype, qclass, pos + 4))
}

/// Build a DNS response answering a blocked query with 0.0.0.0 / ::.
fn build_blocked_response(packet: &[u8], question_end: usize, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 28);
    // Header: same ID, QR=1, RA=1, RCODE=0, preserve RD from the query.
    out.extend_from_slice(&packet[0..2]);
    let query_flags = u16::from_be_bytes([packet[2], packet[3]]);
    let flags: u16 = 0x8000 | 0x0080 | (query_flags & 0x0100);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                                                // Question section, copied verbatim.
    out.extend_from_slice(&packet[12..question_end]);
    // Answer: name pointer to offset 12, type, class IN, TTL 60, RDATA.
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    if qtype == 1 {
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&[0; 16]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        p
    }

    fn engine_with(rules: &[&str]) -> FilterEngine {
        let mut e = FilterEngine::new();
        e.load_rules(rules.iter().map(|s| s.to_string()).collect());
        e
    }

    #[test]
    fn blocked_a_query_is_answered_with_0_0_0_0() {
        let e = engine_with(&["ads.example.com"]);
        let q = query(0x1234, "ads.example.com", 1);
        let DnsDecision::Blocked(resp) = decide(&q, &e) else {
            panic!("expected Blocked, got {:?}", decide(&q, &e));
        };
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // same ID
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[resp.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn blocked_aaaa_query_is_answered_with_ipv6_unspecified() {
        let e = engine_with(&["ads.example.com"]);
        let q = query(0x0007, "ADS.example.com", 28);
        let DnsDecision::Blocked(resp) = decide(&q, &e) else {
            panic!("expected Blocked");
        };
        assert_eq!(&resp[resp.len() - 16..], &[0; 16]);
    }

    #[test]
    fn allowed_query_is_forwarded() {
        let e = engine_with(&["ads.example.com"]);
        assert_eq!(
            decide(&query(1, "example.com", 1), &e),
            DnsDecision::Forward
        );
    }

    #[test]
    fn allowlist_wins_in_dns_too() {
        let mut e = engine_with(&["example.com"]);
        e.add_to_allowlist("ads.example.com");
        assert_eq!(
            decide(&query(1, "ads.example.com", 1), &e),
            DnsDecision::Forward
        );
    }

    #[test]
    fn non_address_query_is_forwarded() {
        let e = engine_with(&["ads.example.com"]);
        assert_eq!(
            decide(&query(1, "ads.example.com", 15), &e), // MX
            DnsDecision::Forward
        );
    }

    #[test]
    fn malformed_packets_are_dropped() {
        let e = engine_with(&["ads.example.com"]);
        assert_eq!(decide(&[], &e), DnsDecision::Drop);
        assert_eq!(decide(&[0; 11], &e), DnsDecision::Drop);
        let mut truncated = query(1, "ads.example.com", 1);
        truncated.truncate(15);
        assert_eq!(decide(&truncated, &e), DnsDecision::Drop);
        // Response packet (QR set) is not a query.
        let mut response = query(1, "ads.example.com", 1);
        response[2] = 0x81;
        assert_eq!(decide(&response, &e), DnsDecision::Drop);
    }
}
