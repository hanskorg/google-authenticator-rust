// MIT License
//
// Copyright (c) 2018 hanskorg
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use hmac_sha1::hmac_sha1;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
#[cfg(feature = "with-qrcode")]
use qrcode::render::svg;
#[cfg(feature = "with-qrcode")]
use qrcode::types::QrError;
#[cfg(feature = "with-qrcode")]
use qrcode::{EcLevel, QrCode};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{error, fmt, result};

/// cbindgen:ignore
const DEFAULT_CODE_LEN: usize = 6;
/// cbindgen:ignore
const CODE_LEN_MIN: usize = 6;
/// cbindgen:ignore
const CODE_LEN_MAX: usize = 8;
/// cbindgen:ignore
const MIN_SECRET_LEN: usize = 16;
/// cbindgen:ignore
const MAX_SECRET_LEN: usize = 128;
/// cbindgen:ignore
const TIME_STEP_SECONDS: u64 = 30;
/// cbindgen:ignore
const MAX_DISCREPANCY_SLICES: u64 = 10;
/// cbindgen:ignore
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
#[cfg(feature = "with-qrcode")]
/// cbindgen:ignore
const DEFAULT_QR_DIMENSION: u32 = 200;
#[cfg(feature = "with-qrcode")]
/// cbindgen:ignore
const MAX_QR_DIMENSION: u32 = 4096;

/// Controls the amount of fault tolerance that the QR code should accept. Require the feature
/// flag `with-qrcode`.
// This is a new enum to use in our public interface instead of qrcode::EcLevel.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub enum ErrorCorrectionLevel {
    /// 7% of data bytes can be restored.
    Low = 0,
    /// 15% of data bytes can be restored.
    Medium = 1,
    /// 25% of data bytes can be restored.
    Quartile = 2,
    /// 30% of data bytes can be restored.
    High = 3,
}

impl ErrorCorrectionLevel {
    /// Converts the C-compatible numeric discriminant to an error correction level.
    ///
    /// Returns `None` if `value` is not one of the four defined levels.
    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Low),
            1 => Some(Self::Medium),
            2 => Some(Self::Quartile),
            3 => Some(Self::High),
            _ => None,
        }
    }
}

use self::ErrorCorrectionLevel::*;

impl fmt::Display for ErrorCorrectionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result = match self {
            Low => 'L',
            Medium => 'M',
            Quartile => 'Q',
            High => 'H',
        };
        write!(f, "{}", result)
    }
}

#[cfg(feature = "with-qrcode")]
impl From<ErrorCorrectionLevel> for qrcode::EcLevel {
    fn from(level: ErrorCorrectionLevel) -> Self {
        match level {
            ErrorCorrectionLevel::High => EcLevel::H,
            ErrorCorrectionLevel::Medium => EcLevel::M,
            ErrorCorrectionLevel::Quartile => EcLevel::Q,
            ErrorCorrectionLevel::Low => EcLevel::L,
        }
    }
}

/// The main interface of this library. It exports several functions that are necessary to interface
/// with Google Authenticator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoogleAuthenticator {
    code_len: usize,
}

impl Default for GoogleAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleAuthenticator {
    /// Create a new `GoogleAuthenticator` using the default implementation. This means that the
    /// codes generated have a length of 6.
    ///
    /// ### Example
    /// ```
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let auth = GoogleAuthenticator::new();
    /// ```
    pub const fn new() -> Self {
        Self {
            code_len: DEFAULT_CODE_LEN,
        }
    }

    /// Use this method to configure the length of the generated code.
    ///
    /// Supported values are 6, 7, and 8. If an unsupported length is configured, code generation
    /// returns an error and verification returns `false`.
    ///
    /// ### Example
    /// ```rust
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let auth = GoogleAuthenticator::new()
    ///     .with_code_length(8);
    /// ```
    pub fn with_code_length(mut self, code_length: usize) -> Self {
        self.code_len = code_length;
        self
    }

    /// Create a new Base32 secret.
    ///
    /// `length` is the requested number of Base32 characters. Values below 16 cannot be used by
    /// [`GoogleAuthenticator::get_code`], and 32 characters (160 bits) are recommended.
    ///
    /// Example:
    /// ```rust
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let google_authenticator = GoogleAuthenticator::new();
    /// let secret = google_authenticator.create_secret(32);
    /// ```
    pub fn create_secret(&self, length: u8) -> String {
        (0..usize::from(length))
            .map(|_| char::from(BASE32_ALPHABET[usize::from(rand::random::<u8>() & 0x1F)]))
            .collect()
    }

    /// Calculate the code for the given secret and point in time. The `secret` parameter is the
    /// Base32 secret configured for this user. The `times_slice` parameter is the TOTP time counter
    /// (the Unix timestamp divided by 30). If `0` is provided, the current time is used.
    ///
    /// The code is calculated according to RFC 6238 by taking the truncated HMAC-SHA1 value modulo
    /// `10^code_len`, so changing the code length changes the generated code instead of merely
    /// adding leading zeros to a 6-digit code.
    ///
    /// ### Example
    /// ```rust
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let authenticator = GoogleAuthenticator::new();
    /// authenticator.get_code("I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3", 1523610659 / 30).unwrap();
    /// ```
    pub fn get_code(&self, secret: &str, times_slice: u64) -> Result<String> {
        self.validate_code_length()?;
        let key = Self::base32_decode(secret)?;
        let message = if times_slice == 0 {
            Self::current_time_slice()
        } else {
            times_slice
        };
        Ok(Self::code_for_key(&key, message, self.code_len))
    }
/// This function verifies that a provided code is correct. The parameter `secret` is used to
/// verify the user and `code` is the code that will be verified.
///
/// `discrepancy` is the maximum number of 30-second time slices before and after `time_slice`
/// that are accepted. Values above 10 are rejected to keep verification work bounded.
///
/// `time_slice` is the TOTP time counter (the Unix timestamp divided by 30). If `0` is
/// provided, the current time is used.
///
/// Verification is stateless and does not prevent replay of an accepted code. Callers should
/// record accepted time slices and reject reuse.
///
/// ### Example
/// ```rust
    /// This function verifies that a provided code is correct. The parameter `secret` is used to
    /// verify the user and `code` is the code that will be verified.
    ///
    /// `discrepancy` is the maximum number of 30-second time slices before and after `time_slice`
    /// that are accepted. Values above 10 are rejected to keep verification work bounded.
    ///
    /// `time_slice` is the TOTP time counter (the Unix timestamp divided by 30). If `0` is
    /// provided, the current time is used.
    ///
    /// Verification is stateless and does not prevent replay of an accepted code. Callers should
    /// record accepted time slices and reject reuse.
    /// ### Example
    /// ```rust
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let authenticator = GoogleAuthenticator::new();
    /// authenticator.verify_code("I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3", "224124", 0, 1523610659 / 30);
    /// ```
    pub fn verify_code(&self, secret: &str, code: &str, discrepancy: u64, time_slice: u64) -> bool {
        if self.validate_code_length().is_err()
            || discrepancy > MAX_DISCREPANCY_SLICES
            || code.len() != self.code_len
            || !code.bytes().all(|byte| byte.is_ascii_digit())
        {
            return false;
        }

        let key = match Self::base32_decode(secret) {
            Ok(key) => key,
            Err(_) => return false,
        };
        let current_time_slice = if time_slice == 0 {
            Self::current_time_slice()
        } else {
            time_slice
        };

        let mut matched = false;
        for offset in 0..=discrepancy {
            if let Some(slice) = current_time_slice.checked_sub(offset) {
                matched |=
                    Self::constant_time_eq(code, &Self::code_for_key(&key, slice, self.code_len));
            }
            if offset != 0 {
                if let Some(slice) = current_time_slice.checked_add(offset) {
                    matched |= Self::constant_time_eq(
                        code,
                        &Self::code_for_key(&key, slice, self.code_len),
                    );
                }
            }
        }
        matched
    }

    /// Creates a standard `otpauth://` URI for use with authenticator apps or third-party QR code
    /// generators.
    ///
    /// The URI includes the configured code length (`digits`), `algorithm=SHA1`, and `period=30`.
    /// Returns an empty string if the configured code length or secret is invalid.
    ///
    /// ### Example
    /// ```rust
    /// use google_authenticator::GoogleAuthenticator;
    ///
    /// let authenticator = GoogleAuthenticator::new();
    /// let uri = authenticator.otpauth_url(
    ///     "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3",
    ///     "alice@example.com",
    ///     "Example",
    /// );
    /// assert!(uri.starts_with("otpauth://totp/"));
    /// ```
    pub fn otpauth_url(&self, secret: &str, name: &str, title: &str) -> String {
        if self.validate_code_length().is_err() || Self::base32_decode(secret).is_err() {
            return String::new();
        }
        self.create_scheme(name, secret, title)
    }

    /// Get a QR-code URL for an image. The returned URL is a local
    /// `data:image/svg+xml;charset=utf-8,...` URL, so the secret is not sent to a third-party
    /// service. For the height and width, if a value of 0 is provided, the default of `200px` is
    /// used; dimensions above 4096 pixels are rejected. `level` is the amount of fault tolerance
    /// that the QR code should accept, see
    /// [this page](https://en.wikipedia.org/wiki/QR_code#Error_correction) for more information.
    ///
    /// Returns an empty string if the inputs are invalid or the QR code cannot be generated.
    ///
    /// ### Example
    /// ```rust
    /// use google_authenticator::{GoogleAuthenticator, ErrorCorrectionLevel};
    ///
    /// let authenticator = GoogleAuthenticator::new();
    /// let url = authenticator.qr_code_url(
    ///     "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3",
    ///     "your company name",
    ///     "hello",
    ///     0,
    ///     0,
    ///     ErrorCorrectionLevel::Medium,
    /// );
    /// assert!(url.starts_with("data:image/svg+xml"));
    /// ```
    #[cfg(feature = "with-qrcode")]
    pub fn qr_code_url(
        &self,
        secret: &str,
        name: &str,
        title: &str,
        width: u32,
        height: u32,
        level: ErrorCorrectionLevel,
    ) -> String {
        match self.qr_code(secret, name, title, width, height, level) {
            Ok(svg) => format!(
                "data:image/svg+xml;charset=utf-8,{}",
                utf8_percent_encode(&svg, NON_ALPHANUMERIC)
            ),
            Err(_) => String::new(),
        }
    }

    /// Creates an in-memory SVG file that can be used to perform 2FA with Google Authenticator. The
    /// `height` and `width` parameters are the minimum dimensions of the generated SVG. When 0 is
    /// supplied here, these values default to `200px`; dimensions above 4096 pixels are rejected.
    ///
    /// ### Example
    /// ```rust
    /// use google_authenticator::{GoogleAuthenticator, ErrorCorrectionLevel};
    ///
    /// let authenticator = GoogleAuthenticator::new();
    /// authenticator.qr_code(
    ///     "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3",
    ///     "your company name",
    ///     "hello",
    ///     0,
    ///     0,
    ///     ErrorCorrectionLevel::Medium,
    /// ).unwrap();
    /// ```
    #[cfg(feature = "with-qrcode")]
    pub fn qr_code(
        &self,
        secret: &str,
        name: &str,
        title: &str,
        width: u32,
        height: u32,
        level: ErrorCorrectionLevel,
    ) -> Result<String> {
        self.validate_code_length()?;
        Self::base32_decode(secret)?;
        let width = if width == 0 {
            DEFAULT_QR_DIMENSION
        } else {
            width
        };
        let height = if height == 0 {
            DEFAULT_QR_DIMENSION
        } else {
            height
        };
        if width > MAX_QR_DIMENSION || height > MAX_QR_DIMENSION {
            return Err(GAError::Error(
                "QR code dimensions must not exceed 4096 pixels",
            ));
        }
        let scheme = self.create_scheme(name, secret, title);
        let code = QrCode::with_error_correction_level(scheme.as_bytes(), level.into())?;
        Ok(code
            .render()
            .min_dimensions(width, height)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build())
    }

    /// Creates a standard `otpauth://` URI from already validated inputs.
    fn create_scheme(&self, name: &str, secret: &str, title: &str) -> String {
        let name = utf8_percent_encode(name, NON_ALPHANUMERIC);
        let title = utf8_percent_encode(title, NON_ALPHANUMERIC);
        let normalized_secret = secret.trim_end_matches('=').to_ascii_uppercase();
        let secret = utf8_percent_encode(&normalized_secret, NON_ALPHANUMERIC);
        format!(
            "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
            name, secret, title, self.code_len, TIME_STEP_SECONDS
        )
    }

    fn validate_code_length(&self) -> Result<()> {
        if (CODE_LEN_MIN..=CODE_LEN_MAX).contains(&self.code_len) {
            Ok(())
        } else {
            Err(GAError::Error("code length must be between 6 and 8"))
        }
    }

    fn current_time_slice() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / TIME_STEP_SECONDS
    }

    fn code_for_key(key: &[u8], time_slice: u64, code_len: usize) -> String {
        let hash = hmac_sha1(key, &time_slice.to_be_bytes());
        let offset = usize::from(hash[hash.len() - 1] & 0x0F);
        let mut truncated_hash = [0u8; 4];
        truncated_hash.copy_from_slice(&hash[offset..offset + 4]);
        let code = u64::from(u32::from_be_bytes(truncated_hash) & 0x7FFF_FFFF);
        let modulus = 10_u64.pow(code_len as u32);
        format!("{:0width$}", code % modulus, width = code_len)
    }

    fn constant_time_eq(left: &str, right: &str) -> bool {
        let left = left.as_bytes();
        let right = right.as_bytes();
        if left.len() != right.len() {
            return false;
        }

        let mut difference = 0u8;
        for (&left_byte, &right_byte) in left.iter().zip(right) {
            difference |= left_byte ^ right_byte;
        }
        difference == 0
    }

    fn base32_decode(secret: &str) -> Result<Vec<u8>> {
        if secret.len() < MIN_SECRET_LEN {
            return Err(GAError::Error(
                "secret is too short; minimum length is 16 base32 characters",
            ));
        }
        if secret.len() > MAX_SECRET_LEN {
            return Err(GAError::Error(
                "secret is too long; maximum length is 128 base32 characters",
            ));
        }

        let unpadded = secret.trim_end_matches('=');
        if unpadded.len() < MIN_SECRET_LEN {
            return Err(GAError::Error(
                "secret is too short; minimum length is 16 base32 characters",
            ));
        }

        let normalized = unpadded.to_ascii_uppercase();
        base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &normalized)
            .ok_or(GAError::Error("secret must be valid base32"))
    }
}

/// Represents any of the reasons why using 2FA with Google Authenticator can fail.
#[derive(Debug)]
pub enum GAError {
    /// An error in the logic of the authenticator. Contains a static string with the error message.
    Error(&'static str),
    /// An error related to the QR code. This variant is only available with the feature flag
    /// `with-qrcode`.
    #[cfg(feature = "with-qrcode")]
    QrError(QrError),
}

impl error::Error for GAError {}

#[cfg(feature = "with-qrcode")]
impl From<QrError> for GAError {
    fn from(err: QrError) -> GAError {
        GAError::QrError(err)
    }
}

impl fmt::Display for GAError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            GAError::Error(desc) => f.write_str(desc),
            #[cfg(feature = "with-qrcode")]
            GAError::QrError(ref err) => fmt::Display::fmt(err, f),
        }
    }
}

/// A type alias that can be used for fallible functions with `google_authenticator`.
pub type Result<T> = result::Result<T, GAError>;

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors_for_6_7_and_8_digits() {
        let vectors = [
            (59_u64 / 30, "287082", "4287082", "94287082"),
            (1_111_111_109_u64 / 30, "081804", "7081804", "07081804"),
            (1_111_111_111_u64 / 30, "050471", "4050471", "14050471"),
            (1_234_567_890_u64 / 30, "005924", "9005924", "89005924"),
            (2_000_000_000_u64 / 30, "279037", "9279037", "69279037"),
            (20_000_000_000_u64 / 30, "353130", "5353130", "65353130"),
        ];

        for &(time_slice, code6, code7, code8) in &vectors {
            for &(code_len, expected) in &[(6, code6), (7, code7), (8, code8)] {
                let auth = GoogleAuthenticator::new().with_code_length(code_len);
                let code = auth.get_code(RFC_SECRET, time_slice).unwrap();
                assert_eq!(code_len, code.len());
                assert_eq!(expected, code);
                assert!(auth.verify_code(RFC_SECRET, &code, 0, time_slice));
            }
        }
    }
}
