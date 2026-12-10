package model;

/**
 * Identifies the hashing algorithms supported by the length extension
 * application.
 *
 * <p>Each enumeration constant represents an algorithm for which a
 * length extension implementation is available.
 */
public enum HashAlgorithm {

    /**
     * MD5, producing a 128-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    MD5
}