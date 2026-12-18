package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Generates byte-aligned SHA-512 message padding.
 *
 * <p>The padding contains a set bit, zero bits and the original unsigned 128-bit message length in
 * bits, serialized in big-endian order. All non-negative Java long byte lengths fit within the
 * SHA-512 bit-length field.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6234#section-4.2">RFC 6234, Section 4.2</a>
 */
public final class Sha512Padding {

    private Sha512Padding() {}

    /**
     * Generates the padding required for a message of the supplied length.
     *
     * @param messageLength the unpadded message length in bytes
     * @return newly allocated padding bytes, excluding the original message
     * @throws IllegalArgumentException if the length is negative
     */
    public static byte[] generate(long messageLength) {
        if (messageLength < 0) {
            throw new IllegalArgumentException("Message length cannot be negative");
        }

        // INTENTIONAL NARROWING: The remainder is always in the range 0-127.
        int remainder = (int) (messageLength % 128);
        int paddingLength = remainder < 112 ? 128 - remainder : 256 - remainder;

        ByteBuffer padding = ByteBuffer.allocate(paddingLength).order(ByteOrder.BIG_ENDIAN);
        // INTENTIONAL NARROWING: Preserve the 0x80 marker bit pattern.
        padding.put((byte) 0x80);

        // Multiplication by eight is represented across two 64-bit words.
        // The upper word retains the bits shifted out of the lower word.
        long highBitLength = messageLength >>> 61;
        // INTENTIONAL TRUNCATION: Retain the low 64 bits of the bit length.
        long lowBitLength = messageLength << 3;
        padding.putLong(paddingLength - 2 * Long.BYTES, highBitLength);
        padding.putLong(paddingLength - Long.BYTES, lowBitLength);
        return padding.array();
    }
}
