use libc::timeval;
use std::ffi::{c_int, c_long, c_uint, c_void};
use std::ptr;

use super::*;

cfg_if! {
    if #[cfg(ossl300)] {
        pub const DTLS1_COOKIE_LENGTH: c_uint = 255;
    } else {
        pub const DTLS1_COOKIE_LENGTH: c_uint = 256;
    }
}

pub const DTLS_CTRL_GET_TIMEOUT: c_int = 73;
pub const DTLS_CTRL_HANDLE_TIMEOUT: c_int = 74;

pub unsafe fn DTLSv1_get_timeout(ssl: *mut SSL, tv: *mut timeval) -> c_long {
    SSL_ctrl(ssl, DTLS_CTRL_GET_TIMEOUT, 0, tv as *mut c_void)
}

pub unsafe fn DTLSv1_handle_timeout(ssl: *mut SSL) -> c_long {
    SSL_ctrl(ssl, DTLS_CTRL_HANDLE_TIMEOUT, 0, ptr::null_mut())
}
