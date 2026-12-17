package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Represents the immutable 256-bit SHA-256 chaining state.
 *
 * <p>Signed Java integers retain the unsigned 32-bit word patterns. The digest serializes all eight
 * chaining words in big-endian order.
 *
 * @param h0 chaining word 0
 * @param h1 chaining word 1
 * @param h2 chaining word 2
 * @param h3 chaining word 3
 * @param h4 chaining word 4
 * @param h5 chaining word 5
 * @param h6 chaining word 6
 * @param h7 chaining word 7
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6234#section-6.2">RFC 6234, Section 6.2</a>
 */
public record Sha256State(int h0, int h1, int h2, int h3, int h4, int h5, int h6, int h7) {

    /**
     * Creates the standard SHA-256 initialization state.
     *
     * @return the initial chaining state
     */
    public static Sha256State initial() {
        return new Sha256State(
                0x6a09e667,
                0xbb67ae85,
                0x3c6ef372,
                0xa54ff53a,
                0x510e527f,
                0x9b05688c,
                0x1f83d9ab,
                0x5be0cd19);
    }

    /**
     * Reconstructs the chaining state from a complete SHA-256 digest.
     *
     * <p>The supplied array is neither modified nor retained.
     *
     * @param digest the 32-byte digest
     * @return the reconstructed state
     * @throws NullPointerException if the digest is null
     * @throws IllegalArgumentException if the digest is not exactly 32 bytes
     */
    public static Sha256State fromDigestBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");
        if (digest.length != 32) {
            throw new IllegalArgumentException("SHA-256 digest must contain exactly 32 bytes");
        }
        ByteBuffer buffer = ByteBuffer.wrap(digest).order(ByteOrder.BIG_ENDIAN);
        return new Sha256State(
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt());
    }

    /**
     * Serializes the chaining state as a SHA-256 digest.
     *
     * @return a newly allocated 32-byte digest
     */
    public byte[] toDigestBytes() {
        return ByteBuffer.allocate(32)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(h0)
                .putInt(h1)
                .putInt(h2)
                .putInt(h3)
                .putInt(h4)
                .putInt(h5)
                .putInt(h6)
                .putInt(h7)
                .array();
    }
}
