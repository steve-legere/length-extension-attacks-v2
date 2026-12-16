package logic;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.HexFormat;
import java.util.stream.IntStream;
import model.DataEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class BinaryCodecTest {

    @ParameterizedTest
    @CsvSource({"UTF8, Aé", "HEX, 41c3a9", "BASE64, QcOp"})
    void testKnownEncodingVectors(DataEncoding encoding, String representation) {

        byte[] expected = bytes(0x41, 0xc3, 0xa9);

        assertArrayEquals(expected, BinaryCodec.decode(encoding, representation));

        assertEquals(representation, BinaryCodec.encode(encoding, expected));
    }

    @ParameterizedTest
    @EnumSource(
            value = DataEncoding.class,
            names = {"HEX", "BASE64", "URL_PERCENT"})
    void testAllByteValues(DataEncoding encoding) {
        byte[] original = bytes(IntStream.range(0, 256).toArray());

        String encoded = BinaryCodec.encode(encoding, original);
        byte[] decoded = BinaryCodec.decode(encoding, encoded);

        assertArrayEquals(original, decoded);
    }

    @ParameterizedTest
    @EnumSource(DataEncoding.class)
    void testEmptyInput(DataEncoding encoding) {
        assertArrayEquals(bytes(), BinaryCodec.decode(encoding, ""));

        assertEquals("", BinaryCodec.encode(encoding, bytes()));
    }

    @ParameterizedTest
    @CsvSource({"HEX, abc", "BASE64, invalid!"})
    void testInvalidRepresentation(DataEncoding encoding, String representation) {

        assertThrows(
                IllegalArgumentException.class, () -> BinaryCodec.decode(encoding, representation));
    }

    @Test
    void testInvalidUtf8Bytes() {
        byte[] invalid = bytes(0x41, 0x80, 0xff);

        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.encode(DataEncoding.UTF8, invalid));
    }

    @Test
    void testMalformedUnicodeText() {
        // An isolated high surrogate is not valid Unicode text.
        String invalid = "\uD800";

        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.decode(DataEncoding.UTF8, invalid));
    }

    @Test
    void testNullInputs() {
        assertThrows(NullPointerException.class, () -> BinaryCodec.decode(null, ""));

        assertThrows(NullPointerException.class, () -> BinaryCodec.decode(DataEncoding.HEX, null));

        assertThrows(NullPointerException.class, () -> BinaryCodec.encode(null, bytes()));

        assertThrows(NullPointerException.class, () -> BinaryCodec.encode(DataEncoding.HEX, null));
    }

    @Test
    void testUrlPercentEncoding() {
        byte[] original = bytes(0x41, 0x20, 0x2b, 0x25, 0x00, 0x80, 0xff, 0x7e);

        String expected = "A%20%2B%25%00%80%FF~";

        assertEquals(expected, BinaryCodec.encode(DataEncoding.URL_PERCENT, original));

        assertArrayEquals(original, BinaryCodec.decode(DataEncoding.URL_PERCENT, expected));
    }

    @Test
    void testUrlUnreservedCharacters() {
        String unreserved =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789-._~";

        byte[] original = BinaryCodec.decode(DataEncoding.UTF8, unreserved);

        assertEquals(unreserved, BinaryCodec.encode(DataEncoding.URL_PERCENT, original));

        assertArrayEquals(original, BinaryCodec.decode(DataEncoding.URL_PERCENT, unreserved));
    }

    @Test
    void testMixedUrlPercentEncoding() {
        byte[] expected = bytes(0x61, 0x2b, 0x62, 0x2f, 0x2b, 0xaf);

        assertArrayEquals(expected, BinaryCodec.decode(DataEncoding.URL_PERCENT, "a+b/%2b%aF"));
    }

    @Test
    void testSinglePassUrlDecoding() {
        byte[] expected = bytes(0x25, 0x32, 0x30);

        assertArrayEquals(expected, BinaryCodec.decode(DataEncoding.URL_PERCENT, "%2520"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"%", "%A", "%GG", "%0G", "%G0", "é", " ", "\n", "%ＦＦ"})
    void testInvalidUrlPercentEncoding(String input) {
        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.decode(DataEncoding.URL_PERCENT, input));
    }

    @Test
    void testBase64UrlEncoding() {
        assertEquals("-_8=", BinaryCodec.encode(DataEncoding.BASE64_URL, bytes(0xfb, 0xff)));
    }

    @Test
    void testBase64UrlPaddedDecoding() {
        assertArrayEquals(bytes(0xfb, 0xff), BinaryCodec.decode(DataEncoding.BASE64_URL, "-_8="));
    }

    @Test
    void testBase64UrlUnpaddedDecoding() {
        assertArrayEquals(bytes(0xfb, 0xff), BinaryCodec.decode(DataEncoding.BASE64_URL, "-_8"));
    }

    /*
     * Do not need to independently verify the correctness of Java's standard library.
     * However, this test also verifies that the application delegates to the correct decoder.
     */
    @Test
    void testBase64UrlRejectsStandardAlphabet() {
        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.decode(DataEncoding.BASE64_URL, "+/8="));
    }

    @Test
    void testBase64UrlInvalidPadding() {
        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.decode(DataEncoding.BASE64_URL, "-_8=="));
    }

    @Test
    void testBase64UrlBinaryRoundTrip() {
        byte[] original = new byte[256];

        for (int i = 0; i < original.length; i++) {
            // INTENTIONAL NARROWING: Generate all 256 possible byte values.
            original[i] = (byte) i;
        }

        String encoded = BinaryCodec.encode(DataEncoding.BASE64_URL, original);

        byte[] decoded = BinaryCodec.decode(DataEncoding.BASE64_URL, encoded);

        assertArrayEquals(original, decoded);

        assertFalse(encoded.contains("+"));
        assertFalse(encoded.contains("/"));
    }

    @ParameterizedTest
    @CsvSource({
        "BASE64,     fb,     +w==, +w",
        "BASE64,     fbff,   +/8=, +/8",
        "BASE64,     fbffff, +///, +///",
        "BASE64_URL, fb,     -w==, -w",
        "BASE64_URL, fbff,   -_8=, -_8",
        "BASE64_URL, fbffff, -___, -___",
        "BASE64,     '',     '',   ''",
        "BASE64_URL, '',     '',   ''"
    })
    void testBase64Padding(
            DataEncoding encoding,
            String hexadecimal,
            String expectedPadded,
            String expectedUnpadded) {

        byte[] original = HexFormat.of().parseHex(hexadecimal);

        String padded = BinaryCodec.encodeBase64(encoding, original, true);

        String unpadded = BinaryCodec.encodeBase64(encoding, original, false);

        // Validate both textual representations.
        assertEquals(expectedPadded, padded);
        assertEquals(expectedUnpadded, unpadded);

        // Verify that both representations recover the original bytes.
        assertArrayEquals(original, BinaryCodec.decode(encoding, padded));
        assertArrayEquals(original, BinaryCodec.decode(encoding, unpadded));

        // Verify that the default encoding behaviour remains padded.
        assertEquals(expectedPadded, BinaryCodec.encode(encoding, original));
    }

    @Test
    void testBase64PaddingUnsupportedEncoding() {
        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.encodeBase64(DataEncoding.HEX, bytes(), false));

        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.encodeBase64(DataEncoding.UTF8, bytes(), false));

        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.encodeBase64(DataEncoding.URL_PERCENT, bytes(), false));
    }

    @Test
    void testBase64PaddingNullInputs() {
        assertThrows(
                NullPointerException.class, () -> BinaryCodec.encodeBase64(null, bytes(), true));

        assertThrows(
                NullPointerException.class,
                () -> BinaryCodec.encodeBase64(DataEncoding.BASE64, null, true));
    }

    @Test
    void testHexOddLengthErrorMessage() {
        IllegalArgumentException exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> BinaryCodec.decode(DataEncoding.HEX, "abcde"));

        assertEquals(
                "Hexadecimal input contains an odd number of characters.", exception.getMessage());
    }

    @Test
    void testHexInvalidCharacterErrorMessage() {
        IllegalArgumentException exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> BinaryCodec.decode(DataEncoding.HEX, "abcdxyz1"));

        assertEquals(
                "Hexadecimal input contains non-hexadecimal characters.", exception.getMessage());
    }
}
