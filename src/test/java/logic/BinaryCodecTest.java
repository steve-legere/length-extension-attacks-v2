package logic;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.stream.IntStream;
import model.DataEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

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
            names = {"HEX", "BASE64"})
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
}
