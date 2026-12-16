package model;

/**
 * Identifies the textual representations supported for binary input and output throughout the
 * application.
 *
 * <p>Encodings affect only the representation of data and do not alter the underlying cryptographic
 * operations.
 */
public enum DataEncoding {

    /** Unicode text represented using UTF-8. */
    UTF8,

    /** Hexadecimal representation of binary data. */
    HEX,

    /** Standard Base64 representation of binary data. */
    BASE64,

    /** URL-safe Base64 representation of binary data (RFC 4648 Section 5). */
    BASE64_URL,

    /** Binary-safe URL percent encoding based on RFC 3986. */
    URL_PERCENT
}
