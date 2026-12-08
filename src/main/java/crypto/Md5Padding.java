package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class Md5Padding {

    public static byte[] generate(long messageLength) {

        if (messageLength < 0) {
            throw new IllegalArgumentException(
                    "Message length cannot be negative"
            );
        }

        // Determine how much of the current block is occupied
        int remainder = (int) (messageLength % 64);

        // Determine the total number of padding bytes required
        int paddingLength = remainder < 56
                ? 64 - remainder
                : 128 - remainder;

        // Allocate a zero-initialized buffer
        ByteBuffer padding = ByteBuffer
                .allocate(paddingLength)
                .order(ByteOrder.LITTLE_ENDIAN);

        // Set the first padding byte
        padding.put((byte) 0x80);

        // Encode the original message length in bits
        padding.putLong(paddingLength - Long.BYTES, messageLength * 8);

        return padding.array();
    }
}