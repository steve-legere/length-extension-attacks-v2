package logic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import model.DataEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class DigestOutputFormatterTest {

    private static final String EXTENDED_DIGEST = "b8b0d4f80f80f56cb001196674c1d3d2";

    @ParameterizedTest
    @CsvSource({
        "HEX, 1a97fb6b822bd7dde9fed7e62e0d3869, b8b0d4f80f80f56cb001196674c1d3d2",
        "HEX, 1A97FB6B822BD7DDE9FED7E62E0D3869, B8B0D4F80F80F56CB001196674C1D3D2",
        "HEX, 1a97FB6B822bd7DDE9fed7E62e0d3869, b8b0d4f80f80f56cb001196674c1d3d2",
        "HEX, 12345678901234567890123456789012, b8b0d4f80f80f56cb001196674c1d3d2",
        "BASE64, Gpf7a4Ir193p/tfmLg04aQ==, uLDU+A+A9WywARlmdMHT0g==",
        "BASE64, Gpf7a4Ir193p/tfmLg04aQ, uLDU+A+A9WywARlmdMHT0g",
        "BASE64_URL, Gpf7a4Ir193p_tfmLg04aQ==, uLDU-A-A9WywARlmdMHT0g==",
        "BASE64_URL, Gpf7a4Ir193p_tfmLg04aQ, uLDU-A-A9WywARlmdMHT0g",
        "URL_PERCENT, %1A%97%FBk%82%2B%D7%DD%E9%FE%D7%E6.%0D8i, %B8%B0%D4%F8%0F%80%F5l%B0%01%19ft%C1%D3%D2"
    })
    void testMatchingRepresentation(
            DataEncoding encoding, String originalRepresentation, String expectedRepresentation) {

        byte[] digest = HexFormat.of().parseHex(EXTENDED_DIGEST);

        String actual =
                DigestOutputFormatter.encodeMatching(encoding, originalRepresentation, digest);

        assertEquals(expectedRepresentation, actual);

        // Verify that representation matching preserves all digest bytes.
        assertArrayEquals(digest, BinaryCodec.decode(encoding, actual));
    }

    @Test
    void testOriginalRepresentationWhitespace() {
        byte[] digest = HexFormat.of().parseHex(EXTENDED_DIGEST);

        String actual =
                DigestOutputFormatter.encodeMatching(
                        DataEncoding.BASE64, "  Gpf7a4Ir193p/tfmLg04aQ==\t", digest);

        assertEquals("uLDU+A+A9WywARlmdMHT0g==", actual);
    }

    @Test
    void testUnsupportedEncoding() {
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DigestOutputFormatter.encodeMatching(
                                DataEncoding.UTF8, "original digest", new byte[16]));
    }

    @Test
    void testNullInputs() {
        assertThrows(
                NullPointerException.class,
                () -> DigestOutputFormatter.encodeMatching(null, "abcd", new byte[16]));

        assertThrows(
                NullPointerException.class,
                () -> DigestOutputFormatter.encodeMatching(DataEncoding.HEX, null, new byte[16]));

        assertThrows(
                NullPointerException.class,
                () -> DigestOutputFormatter.encodeMatching(DataEncoding.HEX, "abcd", null));
    }
}
