//! C API for the AdGuardian filter engine, so Swift (and later Kotlin
//! via JNI wrappers) can call the Rust core.
//!
//! The API is deliberately small and null-safe: every function that takes
//! a pointer returns a defined value (0 / false / null) for a null
//! pointer instead of crashing.
//!
//! Ownership: [`adguardian_engine_new`] returns a heap-allocated
//! [`FilterEngine`] that the caller must free exactly once with
//! [`adguardian_engine_free`].
//!
//! DNS decision codes returned by [`adguardian_dns_decide`]:
//! * `0` — Forward: send the query unchanged to the upstream resolver.
//! * `> 0` — Blocked: that many response bytes were written into `out`.
//! * `-1` — Drop: malformed packet, or a null/invalid argument.
//! * `-2` — Blocked, but `out_capacity` was too small for the response.
//!
//! The matching C header lives in `core/bindings/swift/AdGuardianCore.h`.
//! The Swift tunnel declares the same symbols with `@_silgen_name`.

use std::ffi::{c_char, c_int, CStr};
use std::ptr;

use crate::dns::{decide, DnsDecision};
use crate::FilterEngine;

/// Create a new, empty filter engine. Returns null only on allocation
/// failure (practically never on iOS).
#[no_mangle]
///
/// # Safety
///
/// The returned pointer must be freed exactly once with `adguardian_engine_free`.
pub unsafe extern "C" fn adguardian_engine_new() -> *mut FilterEngine {
    Box::into_raw(Box::new(FilterEngine::new()))
}

/// Free an engine created by [`adguardian_engine_new`]. Null is a no-op.
#[no_mangle]
///
/// # Safety
///
/// The pointer must have been returned by `adguardian_engine_new` and must not be used after this call.
pub unsafe extern "C" fn adguardian_engine_free(engine: *mut FilterEngine) {
    if !engine.is_null() {
        unsafe {
            drop(Box::from_raw(engine));
        }
    }
}

/// Read a null-terminated C string as `&str`. Returns `None` for null or
/// non-UTF-8 input.
fn c_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

/// Load blocklist rules from newline-separated text (`#` comments and
/// empty lines are ignored, same as [`FilterEngine::load_rules_from_text`]).
/// Returns the number of rules actually added, or 0 for a null engine /
/// null text.
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null, which is a safe no-op returning 0) and `text` must be a valid null-terminated C string (or null).
pub unsafe extern "C" fn adguardian_engine_load_rules_text(
    engine: *mut FilterEngine,
    text: *const c_char,
) -> usize {
    let Some(engine) = (unsafe { engine.as_mut() }) else {
        return 0;
    };
    let Some(text) = c_str(text) else {
        return 0;
    };
    engine.load_rules_from_text(text)
}

/// Add one domain to the allowlist. Returns 1 if it was newly added,
/// 0 otherwise (including null arguments).
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null) and `domain` a valid null-terminated C string (or null).
pub unsafe extern "C" fn adguardian_engine_add_allowlist(
    engine: *mut FilterEngine,
    domain: *const c_char,
) -> c_int {
    let Some(engine) = (unsafe { engine.as_mut() }) else {
        return 0;
    };
    let Some(domain) = c_str(domain) else {
        return 0;
    };
    engine.add_to_allowlist(domain) as c_int
}

/// Return 1 if `domain` should be blocked, 0 otherwise (including null
/// arguments).
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null) and `domain` a valid null-terminated C string (or null).
pub unsafe extern "C" fn adguardian_engine_should_block(
    engine: *const FilterEngine,
    domain: *const c_char,
) -> c_int {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return 0;
    };
    let Some(domain) = c_str(domain) else {
        return 0;
    };
    engine.should_block(domain) as c_int
}

/// Number of blocklist rules currently loaded, or 0 for a null engine.
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null).
pub unsafe extern "C" fn adguardian_engine_blocklist_len(engine: *const FilterEngine) -> usize {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return 0;
    };
    engine.blocklist_len()
}

/// Number of allowlist rules currently loaded, or 0 for a null engine.
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null).
pub unsafe extern "C" fn adguardian_engine_allowlist_len(engine: *const FilterEngine) -> usize {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return 0;
    };
    engine.allowlist_len()
}

/// Decide what to do with one raw DNS query packet.
///
/// `packet` / `packet_len` is the DNS payload (not the IP/UDP packet).
/// If the decision is Blocked, the response bytes are written into `out`
/// (capacity `out_capacity`) and the byte count is returned. Forward
/// returns 0 and writes nothing; Drop (malformed packet) returns -1.
/// Null pointers, or a blocked response that does not fit in `out`,
/// return -1 / -2 respectively.
#[no_mangle]
///
/// # Safety
///
/// `engine` must be a live pointer from `adguardian_engine_new` (or null). `packet` must point to `packet_len` readable bytes and `out` to `out_capacity` writable bytes (or both null, which returns -1).
pub unsafe extern "C" fn adguardian_dns_decide(
    engine: *const FilterEngine,
    packet: *const u8,
    packet_len: usize,
    out: *mut u8,
    out_capacity: usize,
) -> isize {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return -1;
    };
    if packet.is_null() || out.is_null() {
        return -1;
    }
    let packet = unsafe { std::slice::from_raw_parts(packet, packet_len) };
    match decide(packet, engine) {
        DnsDecision::Forward => 0,
        DnsDecision::Drop => -1,
        DnsDecision::Blocked(response) => {
            if response.len() > out_capacity {
                return -2;
            }
            unsafe {
                ptr::copy_nonoverlapping(response.as_ptr(), out, response.len());
            }
            response.len() as isize
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn c(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    #[test]
    fn ffi_engine_blocks_and_allowlists() {
        // The FFI functions are `unsafe extern "C" fn` (Clippy
        // not_unsafe_ptr_arg_deref); the test is the unsafe caller here.
        unsafe {
            let engine = adguardian_engine_new();
            assert!(!engine.is_null());
            assert_eq!(adguardian_engine_blocklist_len(engine), 0);
            let added = adguardian_engine_load_rules_text(engine, c("ads.example.com\n").as_ptr());
            assert_eq!(added, 1);
            assert_eq!(
                adguardian_engine_should_block(engine, c("ads.example.com").as_ptr()),
                1
            );
            assert_eq!(
                adguardian_engine_should_block(engine, c("example.com").as_ptr()),
                0
            );
            assert_eq!(
                adguardian_engine_add_allowlist(engine, c("ads.example.com").as_ptr()),
                1
            );
            assert_eq!(
                adguardian_engine_should_block(engine, c("ads.example.com").as_ptr()),
                0
            );
            assert_eq!(adguardian_engine_allowlist_len(engine), 1);
            adguardian_engine_free(engine);
        }
    }

    #[test]
    fn ffi_null_arguments_are_safe() {
        unsafe {
            assert_eq!(
                adguardian_engine_load_rules_text(ptr::null_mut(), c("x").as_ptr()),
                0
            );
            assert_eq!(
                adguardian_engine_should_block(ptr::null(), c("x").as_ptr()),
                0
            );
            assert_eq!(adguardian_engine_blocklist_len(ptr::null()), 0);
            assert_eq!(
                adguardian_dns_decide(ptr::null(), ptr::null(), 0, ptr::null_mut(), 0),
                -1
            );
            // Freeing null must not crash.
            adguardian_engine_free(ptr::null_mut());
        }
    }

    #[test]
    fn ffi_dns_decide_blocks_and_forwards() {
        unsafe {
            let engine = adguardian_engine_new();
            adguardian_engine_load_rules_text(engine, c("ads.example.com\n").as_ptr());
            // Minimal DNS query for ads.example.com, type A, ID 0x1234.
            let mut query = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in ["ads", "example", "com"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&1u16.to_be_bytes());
            query.extend_from_slice(&1u16.to_be_bytes());

            let mut out = vec![0u8; 512];
            let n = adguardian_dns_decide(
                engine,
                query.as_ptr(),
                query.len(),
                out.as_mut_ptr(),
                out.len(),
            );
            assert!(n > 0, "expected Blocked, got {n}");
            assert_eq!(&out[0..2], &[0x12, 0x34]);
            assert_eq!(&out[(n as usize) - 4..(n as usize)], &[0, 0, 0, 0]);

            // Same query for a non-blocked domain: Forward (0), nothing written.
            let mut q = vec![
                0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in ["example", "com"] {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.push(0);
            q.extend_from_slice(&1u16.to_be_bytes());
            q.extend_from_slice(&1u16.to_be_bytes());
            assert_eq!(
                adguardian_dns_decide(engine, q.as_ptr(), q.len(), out.as_mut_ptr(), out.len()),
                0
            );
            // Malformed packet: Drop (-1).
            assert_eq!(
                adguardian_dns_decide(engine, [0u8; 5].as_ptr(), 5, out.as_mut_ptr(), out.len()),
                -1
            );
            // Blocked response that does not fit: -2.
            let mut tiny = vec![0u8; 4];
            assert_eq!(
                adguardian_dns_decide(
                    engine,
                    query.as_ptr(),
                    query.len(),
                    tiny.as_mut_ptr(),
                    tiny.len()
                ),
                -2
            );
            adguardian_engine_free(engine);
        }
    }
}
