package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Generates SHA-1-compatible message padding as defined in RFC 3174, Section 4, and FIPS 180-4,
 * Section 5.1.1.
 *
 * <p>SHA-1 padding consists of a single set bit, zero or more cleared bits, and a 64-bit big-endian
 * representation of the original message length in bits.
 *
 * <p>This implementation supports byte-aligned messages.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc3174">RFC 3174</a>
 */
public final class Sha1Padding {

    /**
     * Maximum supported message length in bytes.
     *
     * <p>SHA-1 requires a message length of less than 2^64 bits. For byte-aligned messages, this
     * corresponds to a maximum length of 2^61 - 1 bytes.
     */
    private static final long MAX_MESSAGE_LENGTH_BYTES = (1L << 61) - 1;

    /** Prevents instantiation of this stateless utility class. */
    private Sha1Padding() {}

    /**
     * Generates the padding required for a message of the specified length.
     *
     * <p>The combined message and padding length will be an exact multiple of the SHA-1 block size
     * of 64 bytes.
     *
     * @param messageLength the original message length in bytes
     * @return the padding bytes, excluding the original message
     * @throws IllegalArgumentException if the message length is negative or exceeds the SHA-1
     *     message length limit
     */
    public static byte[] generate(long messageLength) {

        if (messageLength < 0) {
            throw new IllegalArgumentException("Message length cannot be negative");
        }

        if (messageLength > MAX_MESSAGE_LENGTH_BYTES) {
            throw new IllegalArgumentException("Message length exceeds the SHA-1 limit");
        }

        // Determine the number of bytes occupied in the current block.
        int remainder = (int) (messageLength % 64);

        // Allocate an additional block if insufficient space remains
        // for the padding marker and the 64-bit length field.
        int paddingLength = remainder < 56 ? 64 - remainder : 128 - remainder;

        // Allocate a zero-initialized, big-endian buffer.
        ByteBuffer padding = ByteBuffer.allocate(paddingLength).order(ByteOrder.BIG_ENDIAN);

        // Append the mandatory padding marker.
        padding.put((byte) 0x80);

        // INTENTIONAL SIGNED WRAPAROUND: The message length in bits
        // is an unsigned 64-bit value. Java's signed long preserves
        // the required bit pattern even when the sign bit is set.
        padding.putLong(paddingLength - Long.BYTES, messageLength * 8);

        return padding.array();
    }
}
