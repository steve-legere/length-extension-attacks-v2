package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Md4PaddingTest {

    @ParameterizedTest
    @CsvSource({
        "0, 64, 0000000000000000",
        "3, 61, 1800000000000000",
        "55, 9, b801000000000000",
        "56, 72, c001000000000000",
        "63, 65, f801000000000000",
        "64, 64, 0002000000000000",
        "65, 63, 0802000000000000",
        "119, 9, b803000000000000",
        "120, 72, c003000000000000",
        "127, 65, f803000000000000",
        "128, 64, 0004000000000000",
        "536870912, 64, 0000000001000000",
        "1152921504606846976, 64, 0000000000000080",
        "2305843009213693951, 65, f8ffffffffffffff",
        "2305843009213693952, 64, 0000000000000000",
        "2305843009213693953, 63, 0800000000000000",
        "4611686018427387904, 64, 0000000000000000",
        "9223372036854775807, 65, f8ffffffffffffff"
    })
    void testPadding(long messageLength, int expectedPaddingLength, String expectedBitLength) {
        byte[] padding = Md4Padding.generate(messageLength);

        assertEquals(expectedPaddingLength, padding.length);
        assertEquals(0, (messageLength % 64 + padding.length) % 64);
        assertEquals((byte) 0x80, padding[0]);
        assertArrayEquals(
                new byte[padding.length - 9],
                Arrays.copyOfRange(padding, 1, padding.length - Long.BYTES));
        assertArrayEquals(
                HexFormat.of().parseHex(expectedBitLength),
                Arrays.copyOfRange(padding, padding.length - Long.BYTES, padding.length));
    }

    @ParameterizedTest
    @ValueSource(longs = {-1L, Long.MIN_VALUE})
    void testNegativeMessageLength(long length) {
        assertThrows(IllegalArgumentException.class, () -> Md4Padding.generate(length));
    }
}
