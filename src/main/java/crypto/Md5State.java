package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Represents the immutable 128-bit internal chaining state of MD5.
 *
 * <p>The state consists of four 32-bit words. Although Java represents these words using signed
 * integers, their underlying bit patterns correspond directly to MD5's unsigned 32-bit words.
 *
 * <p>MD5 serializes each state word in little-endian byte order.
 *
 * @param a the first 32-bit state word
 * @param b the second 32-bit state word
 * @param c the third 32-bit state word
 * @param d the fourth 32-bit state word
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
 */
public record Md5State(int a, int b, int c, int d) {

    /**
     * Creates an MD5 state initialized with the standard initialization vector defined in RFC 1321,
     * Section 3.3.
     *
     * @return the initial MD5 chaining state
     */
    public static Md5State initial() {
        return new Md5State(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    }

    /**
     * Reconstructs an MD5 chaining state from a binary digest.
     *
     * <p>The digest consists of four consecutive 32-bit words serialized in little-endian byte
     * order, as defined in RFC 1321.
     *
     * <p>The supplied digest is not modified or retained.
     *
     * @param digest the 16-byte MD5 digest
     * @return the reconstructed MD5 chaining state
     * @throws NullPointerException if the digest is null
     * @throws IllegalArgumentException if the digest is not exactly 16 bytes long
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    public static Md5State fromDigestBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");

        if (digest.length != 16) {
            throw new IllegalArgumentException("MD5 digest must contain exactly 16 bytes");
        }

        ByteBuffer buffer = ByteBuffer.wrap(digest).order(ByteOrder.LITTLE_ENDIAN);

        return new Md5State(buffer.getInt(), buffer.getInt(), buffer.getInt(), buffer.getInt());
    }

    /**
     * Serializes this MD5 chaining state into a binary digest.
     *
     * <p>The four state words are serialized in little-endian byte order, as defined in RFC 1321.
     *
     * @return a newly allocated 16-byte MD5 digest
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    public byte[] toDigestBytes() {
        return ByteBuffer.allocate(16)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(a)
                .putInt(b)
                .putInt(c)
                .putInt(d)
                .array();
    }
}
