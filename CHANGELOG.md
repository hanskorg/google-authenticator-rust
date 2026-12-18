# Changelog
All notable changes to this project will be documented in this file.
This application follows the [Semantic Versioning standard](https://semver.org/).

## Version 0.5.0 (2026-12-18)
- Fixed 7- and 8-digit TOTP generation: the truncated HMAC-SHA1 value is now reduced modulo
  `10^code_len` instead of always modulo `1_000_000`, so longer codes follow RFC 6238.
- Added validation for supported code lengths (6, 7, and 8), bounded verification windows,
  overflow-safe time-slice handling, and constant-time code comparison.
- `qr_code_url` now returns a local `data:image/svg+xml` URI instead of sending secrets to a
  third-party service. `qr_code` and `qr_code_url` require the `with-qrcode` feature.
- Added `GoogleAuthenticator::otpauth_url` with standard `algorithm`, `digits`, and `period`
  parameters and proper URL encoding.
- Hardened the C FFI against null pointers, invalid UTF-8, invalid enum values, and `free_str(NULL)`.
- Fixed macro expansion for downstream crates, the C header include guard and feature gating, and
  the `width` parameter spelling.
- Updated README examples and dependencies.

## Version 0.3.0 (2021-11-15)
- Removed all unsafe code. (#9)
- Change in policy, there is no need for unsafe code in the future. (#9)
- `qrcode::EcLevel` implements `From<ErrorCorrectionLevel>` instead for
`ErrorCorrectionLevel` implementing `Into<qrcode::EcLevel>`
(only when "with-qrcode" feature is enabled). (#9)

## Pre version 0.3.0 (2020-10-12)
All changes before 2020-10-12 where not documented.
This is everything before and including: 388f6933301df132aaf94982b7f15c9dce3f2e06
