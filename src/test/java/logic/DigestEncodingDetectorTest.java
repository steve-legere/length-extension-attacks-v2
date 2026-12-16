package logic;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Optional;
import model.DataEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DigestEncodingDetectorTest {

    private static final String REFERENCE_DIGEST = "912679331fa3047d4ddd866c03e3056f";

    @ParameterizedTest
    @CsvSource({
        "900150983cd24fb0d6963f7d28e17f72, HEX",
        "900150983CD24FB0D6963F7D28E17F72, HEX",
        "DeAdBeEf, HEX",
        "0123456789, HEX",
        "abc, HEX",
        "a, HEX",
        "kAFQmDzST7DWlj99KOF/cg==, BASE64",
        "kAFQmDzST7DWlj99KOF/cg, BASE64",
        "SGVsbG8=, BASE64",
        "SGVsbG8, BASE64",
        "kAFQmDzST7DWlj99KOF_cg==, BASE64_URL",
        "kAFQmDzST7DWlj99KOF_cg, BASE64_URL",
        "-w==, BASE64_URL",
        "%90%01%50%98, URL_PERCENT",
        "%ff%ab, URL_PERCENT",
        "abc%20def, URL_PERCENT"
    })
    void testEncodingDetection(String text, DataEncoding expectedEncoding) {

        assertEquals(Optional.of(expectedEncoding), DigestEncodingDetector.detect(text));
    }

    @ParameterizedTest
    @CsvSource({
        "deadbeef, HEX",
        "ABCDEF, HEX",
        "abc%20def_, URL_PERCENT",
        "abc%20def-, URL_PERCENT",
        "abc%20def+, URL_PERCENT",
        "abc%20def/, URL_PERCENT"
    })
    void testDetectionPrecedence(String text, DataEncoding expectedEncoding) {

        assertEquals(Optional.of(expectedEncoding), DigestEncodingDetector.detect(text));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "   ", "\t", "\n"})
    void testBlankInput(String text) {
        assertThrows(IllegalArgumentException.class, () -> DigestEncodingDetector.detect(text));
    }

    @Test
    void testNullInput() {
        assertThrows(NullPointerException.class, () -> DigestEncodingDetector.detect(null));
    }

    @ParameterizedTest
    @CsvSource({
        "912679331fa3047d4ddd866c03e3056f, HEX",
        "912679331FA3047D4DDD866C03E3056F, HEX",
        "912679331fA3047d4DdD866c03E3056f, HEX",
        "kSZ5Mx+jBH1N3YZsA+MFbw==, BASE64",
        "kSZ5Mx+jBH1N3YZsA+MFbw, BASE64",
        "kSZ5Mx-jBH1N3YZsA-MFbw==, BASE64_URL",
        "kSZ5Mx-jBH1N3YZsA-MFbw, BASE64_URL",
        "%91%26y3%1F%A3%04%7DM%DD%86l%03%E3%05o, URL_PERCENT",
        "%91%26%79%33%1F%A3%04%7D%4D%DD%86%6C%03%E3%05%6F, URL_PERCENT"
    })
    void testDetectionAndDecoding(String text, DataEncoding expectedEncoding) {

        byte[] expectedDigest = HexFormat.of().parseHex(REFERENCE_DIGEST);

        // Detect the encoding of the supplied digest.
        DataEncoding detectedEncoding = DigestEncodingDetector.detect(text).orElseThrow();

        assertEquals(expectedEncoding, detectedEncoding);

        // Decode using the detected encoding.
        byte[] actualDigest = BinaryCodec.decode(detectedEncoding, text);

        // Verify that detection and decoding recover the expected bytes.
        assertArrayEquals(expectedDigest, actualDigest);
    }

    @ParameterizedTest
    @CsvSource({"abc, HEX", "abc%20%GG, URL_PERCENT", "abc%20%, URL_PERCENT", "SGVsbG8===, BASE64"})
    void testMalformedRepresentations(String text, DataEncoding expectedEncoding) {

        DataEncoding detectedEncoding = DigestEncodingDetector.detect(text).orElseThrow();

        // The likely representation can still be identified.
        assertEquals(expectedEncoding, detectedEncoding);

        // Structural validation remains the responsibility of the codec.
        assertThrows(
                IllegalArgumentException.class, () -> BinaryCodec.decode(detectedEncoding, text));
    }

    @Test
    void testHexadecimalPrecedenceDecodingFailure() {
        String text = "AAA";

        DataEncoding detectedEncoding = DigestEncodingDetector.detect(text).orElseThrow();

        assertEquals(DataEncoding.HEX, detectedEncoding);

        // The automatically detected representation is invalid.
        assertThrows(
                IllegalArgumentException.class, () -> BinaryCodec.decode(detectedEncoding, text));

        // Explicitly selecting Base64 would successfully decode the input.
        assertArrayEquals(new byte[2], BinaryCodec.decode(DataEncoding.BASE64, text));
    }

    @Test
    void testAmbiguousDigestLength() {
        String text = "AA".repeat(11);

        DataEncoding detectedEncoding = DigestEncodingDetector.detect(text).orElseThrow();

        assertEquals(DataEncoding.HEX, detectedEncoding);

        byte[] hexadecimalDigest = BinaryCodec.decode(detectedEncoding, text);

        byte[] base64Digest = BinaryCodec.decode(DataEncoding.BASE64, text);

        assertEquals(11, hexadecimalDigest.length);
        assertEquals(16, base64Digest.length);

        assertArrayEquals(HexFormat.of().parseHex(text), hexadecimalDigest);

        assertArrayEquals(new byte[16], base64Digest);
    }

    @Test
    void testIndistinguishableBase64Variants() {
        String text = "SGVsbG8";

        assertEquals(Optional.of(DataEncoding.BASE64), DigestEncodingDetector.detect(text));

        byte[] standard = BinaryCodec.decode(DataEncoding.BASE64, text);

        byte[] urlSafe = BinaryCodec.decode(DataEncoding.BASE64_URL, text);

        assertArrayEquals("Hello".getBytes(StandardCharsets.US_ASCII), standard);

        assertArrayEquals(standard, urlSafe);
    }

    @Test
    void testSingleLayerDecoding() {
        String text = "SGVsbG8%3D";

        DataEncoding detectedEncoding = DigestEncodingDetector.detect(text).orElseThrow();

        assertEquals(DataEncoding.URL_PERCENT, detectedEncoding);

        byte[] decoded = BinaryCodec.decode(detectedEncoding, text);

        assertArrayEquals("SGVsbG8=".getBytes(StandardCharsets.US_ASCII), decoded);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "abc%2",
                "%GG",
                "+_8=",
                "-/8=",
                "SGVs bG8=",
                "ＡＢ",
                "abc!",
                "hello@example.com"
            })
    void testUnrecognizedRepresentations(String text) {
        assertTrue(DigestEncodingDetector.detect(text).isEmpty());
    }
}
