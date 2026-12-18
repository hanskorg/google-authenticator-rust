#![deny(missing_docs)]
#![cfg_attr(not(feature = "clib"), deny(unsafe_code))]
// Copyright 2012-2013 The Rust Project Developers. See the COPYRIGHT
// file at the top-level directory of this distribution and at
// http://rust-lang.org/COPYRIGHT.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! This Rust crate can be used to interact with the Google Authenticator mobile app for 2-factor-authentication.
//! This Rust crates can generate secrets, generate codes, validate codes and present a QR-Code for scanning the secret.
//! It implements TOTP according to RFC6238
//!
//! # Examples
//!
//! ```rust
//! use google_authenticator::GoogleAuthenticator;
//!
//! let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
//!
//! let auth = GoogleAuthenticator::new();
//! let code = auth.get_code(secret, 0).unwrap();
//! if auth.verify_code(secret, code.as_str(), 1, 0) {
//!     println!("match!");
//! }
//! ```

mod authenticator;

pub use authenticator::*;
#[cfg(feature = "clib")]
use std::ffi::{CStr, CString};
#[cfg(feature = "clib")]
use std::os::raw::c_char;

lazy_static::lazy_static! {
    /// A globally accessible, thread safe instance of a `GoogleAuthenticator`. Note that if the
    /// code panics while this variable is in scope, the `std::sync::Mutex` can be poisoned,
    /// preventing further access to this variable.
    pub static ref GA_AUTH: GoogleAuthenticator = GoogleAuthenticator::new();
}

/// A macro that can be used for convenient access to the function
/// `GoogleAuthenticator::create_secret`, by providing a default of `32` to the `length` parameter.
#[macro_export]
macro_rules! create_secret {
    ($length: expr) => {
        $crate::GA_AUTH.create_secret($length)
    };
    () => {
        $crate::GA_AUTH.create_secret(32)
    };
}

/// A macro that can be used for convenient access to the function
/// `GoogleAuthenticator::get_code`, by providing a default of the current time to the
/// `times_slice` parameter.
#[macro_export]
macro_rules! get_code {
    ($secret: expr, $time_slice: expr) => {
        $crate::GA_AUTH.get_code($secret, $time_slice)
    };
    ($secret: expr) => {
        $crate::GA_AUTH.get_code($secret, 0)
    };
}

/// A macro that can be used for convenient access to the function
/// `GoogleAuthenticator::verify_code`, by providing a default of 0 to the `discrepancy` parameter,
/// and the current time to the `times_slice` parameter.
#[macro_export]
macro_rules! verify_code {
    ($secret: expr, $code: expr, $discrepancy: expr, $time_slice: expr) => {
        $crate::GA_AUTH.verify_code($secret, $code, $discrepancy, $time_slice)
    };
    ($secret: expr, $code: expr) => {
        $crate::GA_AUTH.verify_code($secret, $code, 0, 0)
    };
}

/// A macro that can be used for convenient access to the function
/// `GoogleAuthenticator::qr_code_url`, by providing a default of 200 to the `width` parameter, 200
/// to the `height` parameter, and `ErrorCorrectionLevel::Medium` to the `level` parameter.
///
/// The returned URL is a local `data:image/svg+xml;charset=utf-8,...` URI and does not send the
/// secret to a third-party service.
#[macro_export]
#[cfg(feature = "with-qrcode")]
macro_rules! qr_code_url {
    ($secret: expr, $name: expr, $title: expr, $width: expr, $height: expr, $level: expr) => {
        $crate::GA_AUTH.qr_code_url($secret, $name, $title, $width, $height, $level)
    };
    ($secret: expr, $name: expr, $title: expr) => {
        $crate::GA_AUTH.qr_code_url(
            $secret,
            $name,
            $title,
            200,
            200,
            $crate::ErrorCorrectionLevel::Medium,
        )
    };
}

/// A macro that can be used for convenient access to the function
/// `GoogleAuthenticator::qr_code`, by providing a default of 200 to the `width` parameter, 200
/// to the `height` parameter, and `ErrorCorrectionLevel::Medium` to the `level` parameter.
#[macro_export]
#[cfg(feature = "with-qrcode")]
macro_rules! qr_code {
    ($secret: expr, $name: expr, $title: expr, $width: expr, $height: expr, $level: expr) => {
        $crate::GA_AUTH.qr_code($secret, $name, $title, $width, $height, $level)
    };
    ($secret: expr, $name: expr, $title: expr) => {
        $crate::GA_AUTH.qr_code(
            $secret,
            $name,
            $title,
            200,
            200,
            $crate::ErrorCorrectionLevel::Medium,
        )
    };
}

#[cfg(feature = "clib")]
unsafe fn c_str_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: The caller guarantees that `ptr` is a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

#[cfg(feature = "clib")]
fn into_c_string(value: String) -> *const c_char {
    if value.is_empty() {
        return std::ptr::null();
    }
    match CString::new(value) {
        Ok(value) => value.into_raw() as *const c_char,
        Err(_) => std::ptr::null(),
    }
}

/// Creates a new Base32 secret of `len` characters.
///
/// Returns `NULL` if the secret cannot be converted to a C string. The returned string must be
/// released with [`free_str`].
#[cfg(feature = "clib")]
#[no_mangle]
pub extern "C" fn create_secret(len: u8) -> *const c_char {
    match CString::new(GA_AUTH.create_secret(len)) {
        Ok(value) => value.into_raw() as *const c_char,
        Err(_) => std::ptr::null(),
    }
}

/// Generates a local SVG QR code for the given secret.
///
/// # Safety
/// `secret`, `name`, and `title` must each be `NULL` or point to a valid NUL-terminated C string.
/// Passing a dangling or non-NUL-terminated pointer is undefined behavior. Null pointers and
/// invalid UTF-8 return `NULL`.
///
/// `level` must be 0 (`Low`), 1 (`Medium`), 2 (`Quartile`), or 3 (`High`). The returned string
/// must be released with [`free_str`].
#[cfg(all(feature = "with-qrcode", feature = "clib"))]
#[no_mangle]
pub unsafe extern "C" fn qr_code(
    secret: *const c_char,
    name: *const c_char,
    title: *const c_char,
    width: u32,
    height: u32,
    level: i32,
) -> *const c_char {
    let level = match ErrorCorrectionLevel::from_i32(level) {
        Some(level) => level,
        None => return std::ptr::null(),
    };
    let secret = match unsafe { c_str_to_str(secret) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let name = match unsafe { c_str_to_str(name) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let title = match unsafe { c_str_to_str(title) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };

    match GA_AUTH.qr_code(secret, name, title, width, height, level) {
        Ok(value) => into_c_string(value),
        Err(_) => std::ptr::null(),
    }
}

/// Generates a local SVG data URI containing a QR code for the given secret.
///
/// # Safety
/// `secret`, `name`, and `title` must each be `NULL` or point to a valid NUL-terminated C string.
/// Passing a dangling or non-NUL-terminated pointer is undefined behavior. Null pointers and
/// invalid UTF-8 return `NULL`.
///
/// `level` must be 0 (`Low`), 1 (`Medium`), 2 (`Quartile`), or 3 (`High`). The returned string
/// must be released with [`free_str`].
#[cfg(all(feature = "with-qrcode", feature = "clib"))]
#[no_mangle]
pub unsafe extern "C" fn qr_code_url(
    secret: *const c_char,
    name: *const c_char,
    title: *const c_char,
    width: u32,
    height: u32,
    level: i32,
) -> *const c_char {
    let level = match ErrorCorrectionLevel::from_i32(level) {
        Some(level) => level,
        None => return std::ptr::null(),
    };
    let secret = match unsafe { c_str_to_str(secret) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let name = match unsafe { c_str_to_str(name) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let title = match unsafe { c_str_to_str(title) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };

    into_c_string(GA_AUTH.qr_code_url(secret, name, title, width, height, level))
}

/// Creates an `otpauth://` URI for use with authenticator apps or third-party QR code generators.
///
/// # Safety
/// `secret`, `name`, and `title` must each be `NULL` or point to a valid NUL-terminated C string.
/// Passing a dangling or non-NUL-terminated pointer is undefined behavior. Null pointers and
/// invalid UTF-8 return `NULL`.
///
/// The returned string must be released with [`free_str`].
#[cfg(feature = "clib")]
#[no_mangle]
pub unsafe extern "C" fn otpauth_url(
    secret: *const c_char,
    name: *const c_char,
    title: *const c_char,
) -> *const c_char {
    let secret = match unsafe { c_str_to_str(secret) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let name = match unsafe { c_str_to_str(name) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };
    let title = match unsafe { c_str_to_str(title) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };

    into_c_string(GA_AUTH.otpauth_url(secret, name, title))
}

/// Calculates the TOTP code for the given Base32 secret and time slice.
///
/// # Safety
/// `secret` must be `NULL` or point to a valid NUL-terminated C string. Passing a dangling or
/// non-NUL-terminated pointer is undefined behavior. Null pointers, invalid UTF-8, and invalid
/// secrets return `NULL`.
///
/// The returned string must be released with [`free_str`].
#[cfg(feature = "clib")]
#[no_mangle]
pub unsafe extern "C" fn get_code(secret: *const c_char, time_slice: u64) -> *const c_char {
    let secret = match unsafe { c_str_to_str(secret) } {
        Some(value) => value,
        None => return std::ptr::null(),
    };

    match GA_AUTH.get_code(secret, time_slice) {
        Ok(code) => into_c_string(code),
        Err(_) => std::ptr::null(),
    }
}

/// Verifies a TOTP code for the given Base32 secret and time slice.
///
/// # Safety
/// `secret` and `code` must each be `NULL` or point to a valid NUL-terminated C string. Passing a
/// dangling or non-NUL-terminated pointer is undefined behavior. Null pointers and invalid UTF-8
/// return `false`.
#[cfg(feature = "clib")]
#[no_mangle]
pub unsafe extern "C" fn verify_code(
    secret: *const c_char,
    code: *const c_char,
    discrepancy: u64,
    time_slice: u64,
) -> bool {
    let secret = match unsafe { c_str_to_str(secret) } {
        Some(value) => value,
        None => return false,
    };
    let code = match unsafe { c_str_to_str(code) } {
        Some(value) => value,
        None => return false,
    };

    GA_AUTH.verify_code(secret, code, discrepancy, time_slice)
}

/// Frees a C string returned by this library.
///
/// # Safety
/// `str` must be `NULL` or a pointer returned by this library that has not already been freed.
/// Passing a dangling pointer or freeing the same pointer twice is undefined behavior.
#[cfg(feature = "clib")]
#[no_mangle]
pub unsafe extern "C" fn free_str(str: *mut c_char) {
    if str.is_null() {
        return;
    }
    // SAFETY: The caller guarantees that `str` was returned by this library and is not aliased.
    unsafe {
        drop(CString::from_raw(str));
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "with-qrcode")]
    use crate::ErrorCorrectionLevel;
    use crate::GoogleAuthenticator;

    #[test]
    fn create_secret() {
        let auth = GoogleAuthenticator::new();
        let secret = auth.create_secret(32);
        assert_eq!(secret.len(), 32);
        assert!(auth.get_code(&secret, 1).is_ok());
    }

    #[test]
    fn test_code() {
        let auth = GoogleAuthenticator::new();
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        assert_eq!(6, auth.get_code(secret, 1).unwrap().len());
    }

    #[test]
    fn test_code_lengths() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let time_slice = 59 / 30;

        for &(code_length, expected) in &[(6, "287082"), (7, "4287082"), (8, "94287082")] {
            let auth = GoogleAuthenticator::new().with_code_length(code_length);
            assert_eq!(expected, auth.get_code(secret, time_slice).unwrap());
            assert!(auth.verify_code(secret, expected, 0, time_slice));
        }

        let auth = GoogleAuthenticator::new().with_code_length(8);
        assert_eq!("07081804", auth.get_code(secret, 1111111109 / 30).unwrap());
    }

    #[test]
    fn test_verify_code() {
        let auth = GoogleAuthenticator::new();
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        let time_slice = 1523610659 / 30;
        assert!(auth.verify_code(secret, "224124", 3, time_slice));
        assert!(!auth.verify_code(secret, "224125", 3, time_slice));
    }

    #[test]
    fn test_otpauth_url() {
        let auth = GoogleAuthenticator::new();
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        assert_eq!(
            auth.otpauth_url(secret, "secret code", "hi there"),
            "otpauth://totp/secret%20code?secret=I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3&issuer=hi%20there&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[cfg(feature = "with-qrcode")]
    #[test]
    fn test_qr_code_url_is_local() {
        let auth = GoogleAuthenticator::new();
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        let url = auth.qr_code_url(
            secret,
            "secret code",
            "hi there",
            0,
            0,
            ErrorCorrectionLevel::Medium,
        );

        assert!(url.starts_with("data:image/svg+xml;charset=utf-8,"));
        assert!(!url.contains("googleapis.com"));
        assert!(!url.contains("quickchart.io"));
    }

    #[cfg(feature = "with-qrcode")]
    #[test]
    fn test_qr_code() {
        let auth = GoogleAuthenticator::new();
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        let svg = auth
            .qr_code(
                secret,
                "secret_code",
                "hi",
                0,
                0,
                ErrorCorrectionLevel::Medium,
            )
            .unwrap();
        assert!(svg.contains("<svg"));
    }

    #[cfg(feature = "clib")]
    #[test]
    fn test_c_api_handles_null_and_invalid_inputs() {
        use crate::{free_str, get_code, otpauth_url, verify_code};
        use std::ffi::CString;
        use std::ptr;

        let invalid_utf8 = CString::new(vec![0xff_u8]).unwrap();
        let valid = CString::new("I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3").unwrap();
        let code = CString::new("224124").unwrap();

        assert!(unsafe { get_code(ptr::null(), 1) }.is_null());
        assert!(unsafe { get_code(invalid_utf8.as_ptr(), 1) }.is_null());
        assert!(!unsafe { verify_code(ptr::null(), code.as_ptr(), 0, 1) });
        assert!(!unsafe { verify_code(valid.as_ptr(), invalid_utf8.as_ptr(), 0, 1) });
        assert!(unsafe { otpauth_url(ptr::null(), valid.as_ptr(), valid.as_ptr()) }.is_null());
        assert!(
            unsafe { otpauth_url(valid.as_ptr(), invalid_utf8.as_ptr(), valid.as_ptr()) }.is_null()
        );
        unsafe { free_str(ptr::null_mut()) };
    }

    #[cfg(feature = "clib")]
    #[test]
    fn test_c_api_create_secret_and_get_code() {
        use crate::{create_secret, free_str, get_code};
        use std::ffi::CStr;

        let secret_ptr = create_secret(32);
        assert!(!secret_ptr.is_null());
        let secret = unsafe { CStr::from_ptr(secret_ptr) }.to_str().unwrap();
        assert_eq!(secret.len(), 32);

        let code_ptr = unsafe { get_code(secret_ptr, 1) };
        assert!(!code_ptr.is_null());
        let code = unsafe { CStr::from_ptr(code_ptr) }.to_str().unwrap();
        assert_eq!(code.len(), 6);

        unsafe {
            free_str(code_ptr as *mut _);
            free_str(secret_ptr as *mut _);
        }
    }

    #[cfg(feature = "clib")]
    #[test]
    fn test_c_api_otpauth_url() {
        use crate::{free_str, otpauth_url};
        use std::ffi::{CStr, CString};

        let secret = CString::new("I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3").unwrap();
        let name = CString::new("secret code").unwrap();
        let title = CString::new("hi there").unwrap();
        let ptr = unsafe { otpauth_url(secret.as_ptr(), name.as_ptr(), title.as_ptr()) };
        assert!(!ptr.is_null());
        let uri = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
        assert_eq!(
            "otpauth://totp/secret%20code?secret=I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3&issuer=hi%20there&algorithm=SHA1&digits=6&period=30",
            uri
        );
        unsafe { free_str(ptr as *mut _) };
    }

    #[cfg(all(feature = "with-qrcode", feature = "clib"))]
    #[test]
    fn test_c_api_qr_code_and_url() {
        use crate::{free_str, qr_code, qr_code_url};
        use std::ffi::{CStr, CString};
        use std::ptr;

        let secret = CString::new("I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3").unwrap();
        let name = CString::new("secret code").unwrap();
        let title = CString::new("hi there").unwrap();

        let svg_ptr = unsafe { qr_code(secret.as_ptr(), name.as_ptr(), title.as_ptr(), 0, 0, 1) };
        assert!(!svg_ptr.is_null());
        assert!(unsafe { CStr::from_ptr(svg_ptr) }
            .to_str()
            .unwrap()
            .contains("<svg"));

        let url_ptr =
            unsafe { qr_code_url(secret.as_ptr(), name.as_ptr(), title.as_ptr(), 0, 0, 1) };
        assert!(!url_ptr.is_null());
        assert!(unsafe { CStr::from_ptr(url_ptr) }
            .to_str()
            .unwrap()
            .starts_with("data:image/svg+xml;charset=utf-8,"));

        assert!(
            unsafe { qr_code(secret.as_ptr(), name.as_ptr(), title.as_ptr(), 0, 0, 99,) }.is_null()
        );
        assert!(
            unsafe { qr_code_url(ptr::null(), name.as_ptr(), title.as_ptr(), 0, 0, 1,) }.is_null()
        );

        unsafe {
            free_str(svg_ptr as *mut _);
            free_str(url_ptr as *mut _);
        }
    }
}

#[cfg(test)]
mod macro_tests {
    #[test]
    fn create_secret() {
        let secret = create_secret!();
        assert_eq!(secret.len(), 32);
    }

    #[test]
    fn test_code() {
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        let time_slice = 1523610659 / 30;
        let code = get_code!(secret, time_slice).unwrap();
        assert_eq!(6, code.len());
        assert!(verify_code!(secret, &code, 1, time_slice));
    }

    #[cfg(feature = "with-qrcode")]
    #[test]
    fn test_qr_code() {
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        assert!(qr_code!(secret, "qr_code", "name").is_ok());
    }

    #[cfg(feature = "with-qrcode")]
    #[test]
    fn test_qr_code_url() {
        let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
        let url = qr_code_url!(secret, "qr_code", "name");
        assert!(url.starts_with("data:image/svg+xml;charset=utf-8,"));
    }
}
