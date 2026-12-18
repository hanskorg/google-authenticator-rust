# GoogleAuthenticator

[![CI](https://github.com/hanskorg/google-authenticator-rust/actions/workflows/ci.yml/badge.svg?event=push)](https://github.com/hanskorg/google-authenticator-rust/actions/workflows/ci.yml)
![Build Status](https://img.shields.io/crates/v/google-authenticator.svg)

## Introduction

This Rust crate can be used to interact with the Google Authenticator mobile app for two-factor
authentication. It can generate secrets, generate and verify TOTP codes, and render QR codes for
scanning the secret. It implements TOTP according to RFC 6238 and supports 6-, 7-, and 8-digit
codes.

More about Google Authenticator: [Wiki](https://en.wikipedia.org/wiki/Google_Authenticator).

## Usage

Add this to your `Cargo.toml`:

```toml
[dependencies]
google-authenticator = "0.5.0"
```

### C/C++ library

The C/C++ header is available at [src/authenticator.h](src/authenticator.h). Build the library for
your target with Cargo:

```shell
# Example: build the C library with QR code support
cargo build --features clib,with-qrcode --lib --release

# Example: build for Linux musl
cargo build --all-features --lib --release --target x86_64-unknown-linux-musl
```

The QR code declarations are enabled by defining `DEFINE_QRCODE` before including the header.
The header can also be regenerated with [cbindgen](https://github.com/eqrion/cbindgen):

```shell
cbindgen ./ -l c --output src/authenticator.h
```

## Examples

```rust
use google_authenticator::GoogleAuthenticator;

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    let auth = GoogleAuthenticator::new();
    let code = auth.get_code(secret, 0).unwrap();

    assert!(auth.verify_code(secret, &code, 1, 0));
}
```

To generate 8-digit TOTP codes:

```rust
use google_authenticator::GoogleAuthenticator;

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    let auth = GoogleAuthenticator::new().with_code_length(8);
    let code = auth.get_code(secret, 0).unwrap();

    assert_eq!(code.len(), 8);
}
```

The convenience macros use a global authenticator and avoid importing `GA_AUTH`:

```rust
#[macro_use]
extern crate google_authenticator;

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    let time_slice = 1523610659 / 30;

    if let Ok(code) = get_code!(secret, time_slice) {
        println!("{}", verify_code!(secret, &code, 1, time_slice));
    }
}
```

## Get the secret QR code

`qr_code` and `qr_code_url` require the `with-qrcode` feature (enabled by default). `qr_code_url`
returns a local `data:image/svg+xml` URI and does not send the TOTP secret to any third-party
service.

### Get the TOTP URI

`otpauth_url` returns a standard `otpauth://` URI that can be passed to an authenticator app or
used with a QR code generator:

```rust
use google_authenticator::GoogleAuthenticator;

fn main() {
    let auth = GoogleAuthenticator::new();
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    println!("{}", auth.otpauth_url(secret, "alice@example.com", "Example"));
}
```

### Get QR code as SVG

```toml
[dependencies.google-authenticator]
version = "0.5.0"
features = ["with-qrcode"]
```

```rust
use google_authenticator::{ErrorCorrectionLevel, GoogleAuthenticator};

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    let auth = GoogleAuthenticator::new();
    let svg = auth
        .qr_code(secret, "alice@example.com", "Example", 200, 200, ErrorCorrectionLevel::High)
        .unwrap();

    println!("{}", svg);
}
```

### Get QR code as a local data URI

`qr_code_url` returns an SVG data URI and does not make a network request:

```rust
use google_authenticator::{ErrorCorrectionLevel, GoogleAuthenticator};

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";
    let auth = GoogleAuthenticator::new();
    let url = auth.qr_code_url(
        secret,
        "alice@example.com",
        "Example",
        200,
        200,
        ErrorCorrectionLevel::High,
    );

    println!("{}", url);
}
```

Macro examples:

```rust
#[macro_use]
extern crate google_authenticator;

fn main() {
    let secret = "I3VFM3JKMNDJCDH5BMBEEQAW6KJ6NOE3";

    if let Ok(svg) = qr_code!(secret, "alice@example.com", "Example") {
        println!("{}", svg);
    }

    let url = qr_code_url!(secret, "alice@example.com", "Example");
    println!("{}", url);
}
```

## Contributors

Thanks to:
[JHZheng](https://github.com/zjhmale) [Conbas](https://github.com/jtr109)

## FAQ

> You can post a new issue for help.
