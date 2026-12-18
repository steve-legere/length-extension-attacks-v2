package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Generates byte-aligned MD4 padding as defined in RFC 1320, Sections 3.1 and 3.2.
 *
 * <p>The padding contains a set bit, zero bits and the low 64 bits of the original bit length,
 * serialized in little-endian order.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1320#section-3.1">RFC 1320, Section 3.1</a>
 */
public final class Md4Padding {

    private Md4Padding() {}

    /**
     * Generates the padding required for a message of the supplied length.
     *
     * @param messageLength the unpadded length in bytes
     * @return newly allocated padding bytes, excluding the original message
     * @throws IllegalArgumentException if the message length is negative
     */
    public static byte[] generate(long messageLength) {
        if (messageLength < 0) {
            throw new IllegalArgumentException("Message length cannot be negative");
        }

        // INTENTIONAL NARROWING: The remainder is always in the range 0-63.
        int remainder = (int) (messageLength % 64);
        int paddingLength = remainder < 56 ? 64 - remainder : 128 - remainder;

        ByteBuffer padding = ByteBuffer.allocate(paddingLength).order(ByteOrder.LITTLE_ENDIAN);

        // INTENTIONAL NARROWING: Preserve the 0x80 marker bit pattern.
        padding.put((byte) 0x80);

        // INTENTIONAL OVERFLOW: RFC 1320 retains only the low 64 bits of the bit length.
        padding.putLong(paddingLength - Long.BYTES, messageLength * 8);

        return padding.array();
    }
}
