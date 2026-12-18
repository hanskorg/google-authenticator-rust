#ifndef GOOGLE_AUTHENTICATOR_H
#define GOOGLE_AUTHENTICATOR_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#ifndef CF_SWIFT_NAME
#define CF_SWIFT_NAME(...)
#endif

/**
 * Controls the amount of fault tolerance that the QR code should accept. Requires the
 * `with-qrcode` feature flag.
 */
typedef enum ErrorCorrectionLevel {
  /**
   * 7% of data bytes can be restored.
   */
  Low = 0,
  /**
   * 15% of data bytes can be restored.
   */
  Medium = 1,
  /**
   * 25% of data bytes can be restored.
   */
  Quartile = 2,
  /**
   * 30% of data bytes can be restored.
   */
  High = 3,
} ErrorCorrectionLevel;

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * Creates a new Base32 secret of `len` characters.
 *
 * The returned string must be released with `free_str`.
 */
const char *create_secret(uint8_t len) CF_SWIFT_NAME(create_secret(len:));

#if defined(DEFINE_QRCODE)
/**
 * Generates a local SVG QR code for the given secret.
 *
 * The `width` and `height` parameters are the minimum dimensions in pixels. A value of 0 uses the
 * default of 200 pixels. Dimensions above 4096 pixels are rejected.
 *
 * `level` must be one of the `ErrorCorrectionLevel` values (0 through 3). Returns `NULL` on
 * invalid input or QR code generation failure. The returned string must be released with
 * `free_str`.
 */
const char *qr_code(const char *secret,
                    const char *name,
                    const char *title,
                    uint32_t width,
                    uint32_t height,
                    int32_t level) CF_SWIFT_NAME(qr_code(secret:name:title:width:height:level:));

/**
 * Generates a local `data:image/svg+xml;charset=utf-8,...` URL containing a QR code.
 *
 * The `width` and `height` parameters are the minimum dimensions in pixels. A value of 0 uses the
 * default of 200 pixels. Dimensions above 4096 pixels are rejected.
 *
 * `level` must be one of the `ErrorCorrectionLevel` values (0 through 3). Returns `NULL` on
 * invalid input or QR code generation failure. The returned string must be released with
 * `free_str`.
 */
const char *qr_code_url(const char *secret,
                        const char *name,
                        const char *title,
                        uint32_t width,
                        uint32_t height,
                        int32_t level) CF_SWIFT_NAME(qr_code_url(secret:name:title:width:height:level:));
#endif /* defined(DEFINE_QRCODE) */

/**
 * Creates a standard `otpauth://` URI for use with authenticator apps or third-party QR code
 * generators.
 *
 * Returns `NULL` on invalid input. The returned string must be released with `free_str`.
 */
const char *otpauth_url(const char *secret,
                        const char *name,
                        const char *title) CF_SWIFT_NAME(otpauth_url(secret:name:title:));

/**
 * Calculates the TOTP code for the given Base32 secret and time slice.
 *
 * `time_slice` is the Unix timestamp divided by 30. A value of 0 uses the current time. Returns
 * `NULL` on invalid input. The returned string must be released with `free_str`.
 */
const char *get_code(const char *secret,
                     uint64_t time_slice) CF_SWIFT_NAME(get_code(secret:time_slice:));

/**
 * Verifies a TOTP code for the given Base32 secret and time slice.
 *
 * `discrepancy` is the maximum number of 30-second slices before and after `time_slice` that are
 * accepted. Values above 10 are rejected. `time_slice` is the Unix timestamp divided by 30; a
 * value of 0 uses the current time.
 */
bool verify_code(const char *secret,
                 const char *code,
                 uint64_t discrepancy,
                 uint64_t time_slice) CF_SWIFT_NAME(verify_code(secret:code:discrepancy:time_slice:));

/**
 * Frees a C string returned by this library.
 *
 * Passing `NULL` is safe. The same pointer must not be freed more than once.
 */
void free_str(char *str) CF_SWIFT_NAME(free_str(str:));

#ifdef __cplusplus
} /* extern "C" */
#endif /* __cplusplus */

#endif /* GOOGLE_AUTHENTICATOR_H */
