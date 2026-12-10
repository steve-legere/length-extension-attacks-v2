package logic;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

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
}
