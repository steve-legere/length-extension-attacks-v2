package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Represents the immutable 160-bit SHA-1 chaining state.
 *
 * <p>The five signed Java integers preserve the underlying unsigned 32-bit word patterns. SHA-1
 * serializes its state words in big-endian byte order.
 *
 * @param h0 the first state word
 * @param h1 the second state word
 * @param h2 the third state word
 * @param h3 the fourth state word
 * @param h4 the fifth state word
 * @see <a href="https://www.rfc-editor.org/rfc/rfc3174">RFC 3174</a>
 */
public record Sha1State(int h0, int h1, int h2, int h3, int h4) {

    /**
     * Creates the standard initial SHA-1 chaining state.
     *
     * @return the initial SHA-1 state
     */
    public static Sha1State initial() {
        return new Sha1State(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0);
    }

    /**
     * Reconstructs the chaining state from a complete SHA-1 digest.
     *
     * <p>The input array is neither modified nor retained.
     *
     * @param digest the 20-byte digest
     * @return the reconstructed state
     * @throws NullPointerException if the digest is null
     * @throws IllegalArgumentException if the digest is not exactly 20 bytes
     */
    public static Sha1State fromDigestBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");

        if (digest.length != 20) {
            throw new IllegalArgumentException("SHA-1 digest must contain exactly 20 bytes");
        }

        ByteBuffer buffer = ByteBuffer.wrap(digest).order(ByteOrder.BIG_ENDIAN);

        return new Sha1State(
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt());
    }

    /**
     * Serializes the state as a binary SHA-1 digest.
     *
     * @return a newly allocated 20-byte digest
     */
    public byte[] toDigestBytes() {
        return ByteBuffer.allocate(20)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(h0)
                .putInt(h1)
                .putInt(h2)
                .putInt(h3)
                .putInt(h4)
                .array();
    }
}
