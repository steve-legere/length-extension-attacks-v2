package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Represents the immutable 128-bit internal chaining state of MD4.
 *
 * <p>The state consists of four 32-bit words. Although Java represents these words using signed
 * integers, their underlying bit patterns correspond directly to MD4's unsigned 32-bit words.
 *
 * <p>MD4 serializes each state word in little-endian byte order.
 *
 * @param a the first 32-bit state word
 * @param b the second 32-bit state word
 * @param c the third 32-bit state word
 * @param d the fourth 32-bit state word
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1320">RFC 1320</a>
 */
public record Md4State(int a, int b, int c, int d) {

    /**
     * Creates an MD4 state initialized with the standard initialization vector defined in RFC 1320,
     * Section 3.3.
     *
     * @return the initial MD4 chaining state
     */
    public static Md4State initial() {
        return new Md4State(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    }

    /**
     * Reconstructs an MD4 chaining state from a binary digest.
     *
     * <p>The digest consists of four consecutive 32-bit words serialized in little-endian byte
     * order, as defined in RFC 1320.
     *
     * <p>The supplied digest is not modified or retained.
     *
     * @param digest the 16-byte MD4 digest
     * @return the reconstructed MD4 chaining state
     * @throws NullPointerException if the digest is null
     * @throws IllegalArgumentException if the digest is not exactly 16 bytes long
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1320">RFC 1320</a>
     */
    public static Md4State fromDigestBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");

        if (digest.length != 16) {
            throw new IllegalArgumentException("MD4 digest must contain exactly 16 bytes");
        }

        ByteBuffer buffer = ByteBuffer.wrap(digest).order(ByteOrder.LITTLE_ENDIAN);

        return new Md4State(buffer.getInt(), buffer.getInt(), buffer.getInt(), buffer.getInt());
    }

    /**
     * Serializes this MD4 chaining state into a binary digest.
     *
     * <p>The four state words are serialized in little-endian byte order, as defined in RFC 1320.
     *
     * @return a newly allocated 16-byte MD4 digest
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1320">RFC 1320</a>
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
