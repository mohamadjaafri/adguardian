/* AdGuardianCore.h — C API of the AdGuardian Rust filter core.
 *
 * This header documents the symbols exported by core/engine (cdylib).
 * Keep it in sync with core/engine/src/ffi.rs. The Swift tunnel
 * declares the same symbols with @_silgen_name, so no bridging header
 * is needed; this file is for C callers and documentation.
 *
 * Decision codes from adguardian_dns_decide():
 *   0  = Forward (send the query unchanged to the upstream resolver)
 *   >0 = Blocked (that many response bytes were written into `out`)
 *   -1 = Drop (malformed packet, or a null/invalid argument)
 *   -2 = Blocked, but `out_capacity` was too small for the response
 */

#ifndef ADGUARDIAN_CORE_H
#define ADGUARDIAN_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AdGuardianEngine AdGuardianEngine;

AdGuardianEngine *adguardian_engine_new(void);
void adguardian_engine_free(AdGuardianEngine *engine);

/* Load blocklist rules from newline-separated text. Returns the number
 * of rules actually added. */
size_t adguardian_engine_load_rules_text(AdGuardianEngine *engine,
                                         const char *text);

/* Add one domain to the allowlist. Returns 1 if newly added, 0 otherwise. */
int adguardian_engine_add_allowlist(AdGuardianEngine *engine,
                                    const char *domain);

/* Returns 1 if `domain` should be blocked, 0 otherwise. */
int adguardian_engine_should_block(const AdGuardianEngine *engine,
                                   const char *domain);

size_t adguardian_engine_blocklist_len(const AdGuardianEngine *engine);
size_t adguardian_engine_allowlist_len(const AdGuardianEngine *engine);

/* Decide what to do with one raw DNS query packet (the DNS payload,
 * not the IP/UDP packet). See the decision codes above. */
long adguardian_dns_decide(const AdGuardianEngine *engine,
                           const uint8_t *packet, size_t packet_len,
                           uint8_t *out, size_t out_capacity);

#ifdef __cplusplus
}
#endif

#endif /* ADGUARDIAN_CORE_H */
