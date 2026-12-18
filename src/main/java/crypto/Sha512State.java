package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Represents the immutable 512-bit SHA-512 chaining state.
 *
 * <p>Signed Java longs retain the unsigned 64-bit word patterns. The digest
 * serializes all eight chaining words in big-endian order.
 *
 * @param h0 chaining word 0
 * @param h1 chaining word 1
 * @param h2 chaining word 2
 * @param h3 chaining word 3
 * @param h4 chaining word 4
 * @param h5 chaining word 5
 * @param h6 chaining word 6
 * @param h7 chaining word 7
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6234#section-6.3">RFC 6234, Section 6.3</a>
 */
public record Sha512State(long h0, long h1, long h2, long h3, long h4, long h5, long h6, long h7) {

    /**
     * Creates the standard SHA-512 initialization state.
     *
     * @return the initial chaining state
     */
    public static Sha512State initial() {
        return new Sha512State(
                0x6a09e667f3bcc908L,
                0xbb67ae8584caa73bL,
                0x3c6ef372fe94f82bL,
                0xa54ff53a5f1d36f1L,
                0x510e527fade682d1L,
                0x9b05688c2b3e6c1fL,
                0x1f83d9abfb41bd6bL,
                0x5be0cd19137e2179L);
    }

    /**
     * Reconstructs the chaining state from a complete SHA-512 digest.
     *
     * <p>The supplied array is neither modified nor retained.
     *
     * @param digest the 64-byte digest
     * @return the reconstructed state
     * @throws NullPointerException if the digest is null
     * @throws IllegalArgumentException if the digest is not exactly 64 bytes
     */
    public static Sha512State fromDigestBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");
        if (digest.length != 64) {
            throw new IllegalArgumentException("SHA-512 digest must contain exactly 64 bytes");
        }
        ByteBuffer buffer = ByteBuffer.wrap(digest).order(ByteOrder.BIG_ENDIAN);
        return new Sha512State(
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong(),
                buffer.getLong());
    }

    /**
     * Serializes the chaining state as a SHA-512 digest.
     *
     * @return a newly allocated 64-byte digest
     */
    public byte[] toDigestBytes() {
        return ByteBuffer.allocate(64)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(h0)
                .putLong(h1)
                .putLong(h2)
                .putLong(h3)
                .putLong(h4)
                .putLong(h5)
                .putLong(h6)
                .putLong(h7)
                .array();
    }
}
