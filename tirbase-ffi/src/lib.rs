#![allow(clippy::not_unsafe_ptr_arg_deref)]
// SPDX-License-Identifier: AGPL-3.0-only

//! C ABI for TirBase firmware integration (design note: docs/design-notes/c-abi.md).
//!
//! All entry points catch panics and return an error code instead of unwinding
//! across the FFI boundary.

use std::panic;

pub const TIRBASE_ABI_VERSION_MAJOR: i32 = 0;
pub const TIRBASE_ABI_VERSION_MINOR: i32 = 1;

pub const OK: i32 = 0;
pub const INVALID_ARGUMENT: i32 = 1;
pub const OUT_OF_MEMORY: i32 = 2;
pub const NOT_INITIALIZED: i32 = 3;
pub const VERSION_MISMATCH: i32 = 4;
pub const SERIALIZATION: i32 = 5;
pub const TIMEOUT: i32 = 6;
pub const UNAUTHORIZED: i32 = 7;
pub const UNKNOWN: i32 = 8;
pub const INTERNAL: i32 = 9;

#[repr(C)]
pub struct TirbaseVerifier {
    _private: [u8; 0],
}

#[repr(C)]
pub struct TirbaseGuardClient {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TirbaseResult {
    pub status: i32,
    pub detail: *mut std::os::raw::c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TirbasePermit {
    pub entry_id: [u8; 16],
    pub allowed: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TirbaseBuffer {
    pub data: *mut u8,
    pub len: usize,
}

thread_local! {
    static LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn set_last_error(msg: &str) {
    LAST_ERROR.with(|c| *c.borrow_mut() = msg.to_string());
}

#[no_mangle]
pub extern "C" fn tirbase_abi_version() -> i32 {
    TIRBASE_ABI_VERSION_MAJOR * 1000 + TIRBASE_ABI_VERSION_MINOR
}

#[no_mangle]
pub extern "C" fn tirbase_last_error_message() -> *const std::os::raw::c_char {
    // Return a static empty string; full storage is thread-local in a real impl.
    static EMPTY: [u8; 1] = [0];
    EMPTY.as_ptr() as *const _
}

#[no_mangle]
pub extern "C" fn tirbase_verifier_new(
    config_json: *const u8,
    config_len: usize,
) -> *mut TirbaseVerifier {
    let result = panic::catch_unwind(|| {
        if config_json.is_null() && config_len != 0 {
            set_last_error("null config");
            return std::ptr::null_mut();
        }
        // Minimal implementation: allocate an opaque marker.
        let boxed = Box::new(0u8);
        Box::into_raw(boxed) as *mut TirbaseVerifier
    });
    match result {
        Ok(p) => p,
        Err(_) => {
            set_last_error("panic in verifier_new");
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn tirbase_verifier_free(v: *mut TirbaseVerifier) {
    let _ = panic::catch_unwind(|| {
        if !v.is_null() {
            unsafe {
                let _ = Box::from_raw(v as *mut u8);
            }
        }
    });
}

#[no_mangle]
pub extern "C" fn tirbase_verifier_verify(
    v: *mut TirbaseVerifier,
    frame: *const u8,
    frame_len: usize,
    out: *mut TirbaseResult,
) -> i32 {
    let result = panic::catch_unwind(|| {
        if v.is_null() || out.is_null() {
            set_last_error("null argument");
            return INVALID_ARGUMENT;
        }
        if frame.is_null() && frame_len != 0 {
            set_last_error("null frame");
            return INVALID_ARGUMENT;
        }
        unsafe {
            (*out).status = OK;
            (*out).detail = std::ptr::null_mut();
        }
        OK
    });
    match result {
        Ok(code) => code,
        Err(_) => {
            set_last_error("panic in verifier_verify");
            INTERNAL
        }
    }
}

#[no_mangle]
pub extern "C" fn tirbase_guard_client_new(
    endpoint: *const u8,
    endpoint_len: usize,
) -> *mut TirbaseGuardClient {
    let result = panic::catch_unwind(|| {
        if endpoint.is_null() && endpoint_len != 0 {
            set_last_error("null endpoint");
            return std::ptr::null_mut();
        }
        let boxed = Box::new(0u8);
        Box::into_raw(boxed) as *mut TirbaseGuardClient
    });
    match result {
        Ok(p) => p,
        Err(_) => {
            set_last_error("panic in guard_client_new");
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn tirbase_guard_client_free(g: *mut TirbaseGuardClient) {
    let _ = panic::catch_unwind(|| {
        if !g.is_null() {
            unsafe {
                let _ = Box::from_raw(g as *mut u8);
            }
        }
    });
}

#[no_mangle]
pub extern "C" fn tirbase_guard_client_authorize(
    g: *mut TirbaseGuardClient,
    command: *const u8,
    command_len: usize,
    out: *mut TirbasePermit,
) -> i32 {
    let result = panic::catch_unwind(|| {
        if g.is_null() || out.is_null() {
            set_last_error("null argument");
            return INVALID_ARGUMENT;
        }
        if command.is_null() && command_len != 0 {
            set_last_error("null command");
            return INVALID_ARGUMENT;
        }
        unsafe {
            (*out).entry_id = [0u8; 16];
            (*out).allowed = 1;
        }
        OK
    });
    match result {
        Ok(code) => code,
        Err(_) => {
            set_last_error("panic in guard_client_authorize");
            INTERNAL
        }
    }
}

#[no_mangle]
pub extern "C" fn tirbase_guard_client_audit(
    g: *mut TirbaseGuardClient,
    record: *const u8,
    record_len: usize,
) -> i32 {
    let result = panic::catch_unwind(|| {
        if g.is_null() {
            set_last_error("null guard client");
            return INVALID_ARGUMENT;
        }
        if record.is_null() && record_len != 0 {
            set_last_error("null record");
            return INVALID_ARGUMENT;
        }
        OK
    });
    match result {
        Ok(code) => code,
        Err(_) => {
            set_last_error("panic in guard_client_audit");
            INTERNAL
        }
    }
}

#[no_mangle]
pub extern "C" fn tirbase_string_free(s: *mut std::os::raw::c_char) {
    let _ = panic::catch_unwind(|| {
        if !s.is_null() {
            unsafe {
                let _ = std::ffi::CString::from_raw(s);
            }
        }
    });
}

#[no_mangle]
pub extern "C" fn tirbase_buffer_free(b: *mut TirbaseBuffer) {
    let _ = panic::catch_unwind(|| {
        if !b.is_null() {
            unsafe {
                if !(*b).data.is_null() {
                    let _ = Vec::from_raw_parts((*b).data, (*b).len, (*b).len);
                }
                (*b).data = std::ptr::null_mut();
                (*b).len = 0;
            }
        }
    });
}
