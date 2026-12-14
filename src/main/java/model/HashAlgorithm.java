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
     * MD5, producing a 128-bit digest.
     *
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    MD5(16);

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
     * Returns the digest length in bytes.
     *
     * @return the digest length in bytes
     */
    public int digestLengthBytes() {
        return digestLengthBytes;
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
     * Returns the number of characters required to represent the digest in hexadecimal notation.
     *
     * @return the hexadecimal digest length
     */
    public int digestLengthHex() {
        return digestLengthBytes * 2;
    }
}
