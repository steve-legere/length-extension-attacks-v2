package crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class Md5LengthExtensionTest {

    @ParameterizedTest
    @CsvSource({
        "0,  0, 64, 0000000000000000",
        "16, 3, 45, 9800000000000000",
        "16, 39, 9, b801000000000000",
        "16, 40, 72, c001000000000000",
        "8, 56, 64, 0002000000000000"
    })
    void testGluePadding(
            long secretLength,
            int originalMessageLength,
            int expectedPaddingLength,
            String expectedBitLength) {

        byte[] padding = Md5LengthExtension.gluePadding(secretLength, originalMessageLength);

        // Validate padding length
        assertEquals(expectedPaddingLength, padding.length);

        // Validate block alignment
        assertEquals(0, (secretLength + originalMessageLength + padding.length) % 64);

        // Validate padding marker
        assertEquals((byte) 0x80, padding[0]);

        // Validate encoded bit length
        byte[] encodedBitLength =
                Arrays.copyOfRange(padding, padding.length - Long.BYTES, padding.length);

        assertEquals(expectedBitLength, HexFormat.of().formatHex(encodedBitLength));
    }

    @Test
    void testNegativeLengths() {
        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.gluePadding(-1, 10));

        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.gluePadding(16, -1));
    }

    @Test
    void testLengthOverflow() {
        assertThrows(
                ArithmeticException.class, () -> Md5LengthExtension.gluePadding(Long.MAX_VALUE, 1));
    }
}
