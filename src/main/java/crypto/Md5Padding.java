package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Generates MD5-compatible message padding as defined in RFC 1321, Sections 3.1 and 3.2.
 *
 * <p>MD5 padding consists of a single set bit, zero or more cleared bits, and a 64-bit
 * little-endian representation of the original message length in bits.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
 */
public final class Md5Padding {

    /**
     * Generates the padding required for a message of the specified length.
     *
     * <p>The combined message and padding length will be an exact multiple of the MD5 block size
     * (64 bytes).
     *
     * @param messageLength the original message length in bytes
     * @return the padding bytes, excluding the original message
     * @throws IllegalArgumentException if the message length is negative
     */
    public static byte[] generate(long messageLength) {

        if (messageLength < 0) {
            throw new IllegalArgumentException("Message length cannot be negative");
        }

        // Determine the number of bytes occupied in the current block.
        int remainder = (int) (messageLength % 64);

        // Allocate an additional block if insufficient space remains
        // for the padding marker and the 64-bit length field.
        int paddingLength = remainder < 56 ? 64 - remainder : 128 - remainder;

        // Allocate a zero-initialized, little-endian buffer.
        ByteBuffer padding = ByteBuffer.allocate(paddingLength).order(ByteOrder.LITTLE_ENDIAN);

        // Append the mandatory padding marker.
        padding.put((byte) 0x80);

        // INTENTIONAL OVERFLOW: MD5 encodes only the least significant
        // 64 bits of the original message length in bits.
        // Java's long wraparound implements arithmetic modulo 2^64.
        padding.putLong(paddingLength - Long.BYTES, messageLength * 8);

        return padding.array();
    }
}
