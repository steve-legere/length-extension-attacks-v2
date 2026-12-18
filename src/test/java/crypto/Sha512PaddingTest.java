package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Sha512PaddingTest {

    @ParameterizedTest
    @CsvSource({
        "0, 128, 00000000000000000000000000000000",
        "3, 125, 00000000000000000000000000000018",
        "111, 17, 00000000000000000000000000000378",
        "112, 144, 00000000000000000000000000000380",
        "127, 129, 000000000000000000000000000003f8",
        "128, 128, 00000000000000000000000000000400",
        "239, 17, 00000000000000000000000000000778",
        "240, 144, 00000000000000000000000000000780",
        "255, 129, 000000000000000000000000000007f8",
        "536870912, 128, 00000000000000000000000100000000",
        "1152921504606846976, 128, 00000000000000008000000000000000",
        "2305843009213693951, 129, 0000000000000000fffffffffffffff8",
        "2305843009213693952, 128, 00000000000000010000000000000000",
        "2305843009213693953, 127, 00000000000000010000000000000008",
        "4611686018427387904, 128, 00000000000000020000000000000000",
        "9223372036854775807, 129, 0000000000000003fffffffffffffff8"
    })
    void testPadding(long messageLength, int expectedPaddingLength, String expectedBitLength) {
        byte[] padding = Sha512Padding.generate(messageLength);

        assertEquals(expectedPaddingLength, padding.length);
        assertEquals(0, (messageLength % 128 + padding.length) % 128);
        assertEquals((byte) 0x80, padding[0]);
        assertArrayEquals(
                new byte[padding.length - 17],
                Arrays.copyOfRange(padding, 1, padding.length - 2 * Long.BYTES));
        assertArrayEquals(
                HexFormat.of().parseHex(expectedBitLength),
                Arrays.copyOfRange(padding, padding.length - 2 * Long.BYTES, padding.length));
    }

    @ParameterizedTest
    @ValueSource(longs = {-1L, Long.MIN_VALUE})
    void testNegativeMessageLength(long length) {
        assertThrows(IllegalArgumentException.class, () -> Sha512Padding.generate(length));
    }
}
