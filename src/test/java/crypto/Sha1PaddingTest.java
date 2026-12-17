package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Sha1PaddingTest {

    @ParameterizedTest
    @CsvSource({
        "0,                   64, 0000000000000000",
        "3,                   61, 0000000000000018",
        "55,                   9, 00000000000001b8",
        "56,                  72, 00000000000001c0",
        "63,                  65, 00000000000001f8",
        "64,                  64, 0000000000000200",
        "119,                  9, 00000000000003b8",
        "120,                 72, 00000000000003c0",
        "536870912,           64, 0000000100000000",
        "1152921504606846976, 64, 8000000000000000",
        "2305843009213693951, 65, fffffffffffffff8"
    })
    void testPadding(long messageLength, int expectedPaddingLength, String expectedBitLength) {

        byte[] padding = Sha1Padding.generate(messageLength);

        // Validate padding length.
        assertEquals(expectedPaddingLength, padding.length);

        // Validate block alignment.
        assertEquals(0, (messageLength + padding.length) % 64);

        // Validate the mandatory padding marker.
        assertEquals((byte) 0x80, padding[0]);

        // Validate zero padding.
        byte[] zeroPadding = Arrays.copyOfRange(padding, 1, padding.length - Long.BYTES);

        assertArrayEquals(new byte[zeroPadding.length], zeroPadding);

        // Validate the exact big-endian bit-length representation.
        byte[] encodedBitLength =
                Arrays.copyOfRange(padding, padding.length - Long.BYTES, padding.length);

        assertArrayEquals(HexFormat.of().parseHex(expectedBitLength), encodedBitLength);
    }

    @ParameterizedTest
    @ValueSource(longs = {-1L, Long.MIN_VALUE})
    void testNegativeMessageLength(long messageLength) {

        assertThrows(IllegalArgumentException.class, () -> Sha1Padding.generate(messageLength));
    }

    @ParameterizedTest
    @ValueSource(longs = {2305843009213693952L, Long.MAX_VALUE})
    void testExcessiveMessageLength(long messageLength) {

        assertThrows(IllegalArgumentException.class, () -> Sha1Padding.generate(messageLength));
    }
}
