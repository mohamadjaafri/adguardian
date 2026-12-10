# Security notes

- The filter engine is pure, local domain matching. It makes no
  network requests and stores no DNS history.
- Fail closed on error: if the extension cannot load its rules,
  `startTunnel` throws and the tunnel does not start — it never
  silently pretends to protect.
- Blocked DNS answers are local 0.0.0.0 / :: answers (TTL 60, see
  `core/engine/src/dns.rs`), never a redirect to another page.
- The bundled blocklist is hand-picked (see
  `filters/default/blocklist.txt`); any community list added later
  must have a licence that allows redistribution, and updates must be
  pinned and checksummed.
- This document is a starting point, not a security audit.
