package crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class Md5PaddingTest {

    @ParameterizedTest
    @CsvSource({
            "0,  64,  64",
            "3,  61,  64",
            "55,  9,  64",
            "56, 72, 128",
            "63, 65, 128",
            "64, 64, 128",
            "67, 61, 128"
    })
    void testPadding(long messageLength,
                     int expectedPaddingLength,
                     long expectedTotalLength) {

        byte[] padding = Md5Padding.generate(messageLength);

        // Validate padding and total message lengths
        assertEquals(expectedPaddingLength, padding.length);
        assertEquals(expectedTotalLength, messageLength + padding.length);

        // Validate block alignment
        assertEquals(0, (messageLength + padding.length) % 64);

        // Validate the padding marker
        assertEquals((byte) 0x80, padding[0]);

        // Validate zero padding
        byte[] zeroPadding = Arrays.copyOfRange(
                padding, 1, padding.length - Long.BYTES
        );

        assertArrayEquals(new byte[zeroPadding.length], zeroPadding);

        // Validate little-endian bit-length encoding
        long encodedBitLength = ByteBuffer.wrap(padding)
                .order(ByteOrder.LITTLE_ENDIAN)
                .getLong(padding.length - Long.BYTES);

        assertEquals(messageLength * 8, encodedBitLength);
    }

    @Test
    void testNegativeMessageLength() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md5Padding.generate(-1)
        );
    }
}