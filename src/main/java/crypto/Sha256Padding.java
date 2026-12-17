package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Generates byte-aligned SHA-256 message padding.
 *
 * <p>The padding includes a set bit, zero bits and the original unsigned 64-bit message length in
 * bits, serialized in big-endian order.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6234#section-4.1">RFC 6234, Section 4.1</a>
 */
public final class Sha256Padding {

    /** Largest byte-aligned message permitted by the unsigned 64-bit bit-length field. */
    private static final long MAX_MESSAGE_LENGTH_BYTES = (1L << 61) - 1;

    private Sha256Padding() {}

    /**
     * Generates the padding required for a message of the supplied length.
     *
     * @param messageLength the unpadded message length in bytes
     * @return newly allocated padding bytes, excluding the original message
     * @throws IllegalArgumentException if the length is negative or exceeds the SHA-256 limit
     */
    public static byte[] generate(long messageLength) {
        if (messageLength < 0) {
            throw new IllegalArgumentException("Message length cannot be negative");
        }
        if (messageLength > MAX_MESSAGE_LENGTH_BYTES) {
            throw new IllegalArgumentException("Message length exceeds the SHA-256 limit");
        }

        // INTENTIONAL NARROWING: The remainder is always in the range 0-63.
        int remainder = (int) (messageLength % 64);
        int paddingLength = remainder < 56 ? 64 - remainder : 128 - remainder;

        ByteBuffer padding = ByteBuffer.allocate(paddingLength).order(ByteOrder.BIG_ENDIAN);
        // INTENTIONAL NARROWING: Preserve the 0x80 marker bit pattern.
        padding.put((byte) 0x80);

        // INTENTIONAL SIGNED WRAPAROUND: Preserve the unsigned 64-bit bit length,
        // including values above Long.MAX_VALUE. The byte length was bounded above.
        padding.putLong(paddingLength - Long.BYTES, messageLength * 8);
        return padding.array();
    }
}
