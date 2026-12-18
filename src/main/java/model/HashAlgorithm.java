package model;

/**
 * Identifies the hashing algorithms supported by the length extension application and their
 * associated digest properties.
 *
 * <p>Each enumeration constant represents an algorithm for which a length extension implementation
 * is available.
 */
public enum HashAlgorithm {

    /**
     * MD4, producing a 128-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1320">RFC 1320</a>
     */
    MD4(16),

    /**
     * MD5, producing a 128-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    MD5(16),

    /**
     * SHA-1, producing a 160-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc3174">RFC 3174</a>
     */
    SHA1(20),

    /**
     * SHA-256, producing a 256-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc6234">RFC 6234</a>
     */
    SHA256(32),

    /**
     * SHA-512, producing a 512-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc6234">RFC 6234</a>
     */
    SHA512(64);

    private final int digestLengthBytes;

    /**
     * Defines a hashing algorithm with the specified digest length.
     *
     * @param digestLengthBytes the digest length in bytes
     */
    HashAlgorithm(int digestLengthBytes) {
        this.digestLengthBytes = digestLengthBytes;
    }

    /**
     * Returns the digest length in bits.
     *
     * @return the digest length in bits
     */
    public int digestLengthBits() {
        return digestLengthBytes * Byte.SIZE;
    }

    /**
     * Returns the digest length in bytes.
     *
     * @return the digest length in bytes
     */
    public int digestLengthBytes() {
        return digestLengthBytes;
    }
}
