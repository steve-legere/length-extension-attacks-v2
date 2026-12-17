package logic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import java.util.List;
import model.DataEncoding;
import model.HashAlgorithm;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Exercises SHA-256 through the complete binary and textual application pipeline. */
class Sha256EncodingInteroperabilityTest {

    // Independent reference: SHA-256(secret || message), secret = deadbeef (hex).
    private static final String ORIGINAL_DIGEST =
            "9fe928711190e3749528d8e8c2827a8f7c559ee12631c22e3798e54225db3e0d";
    private static final String EXTENDED_DIGEST =
            "5c878bf987ba739eaeaf6c1d2c5172843073c1279db3c8017f5d0d8ca6665c21";
    private static final String ORIGINAL_MESSAGE = "00ff806162";
    private static final String APPEND_DATA = "fe0042";
    private static final String EXTENDED_MESSAGE =
            "00ff80616280" + "00".repeat(46) + "0000000000000048" + "fe0042";

    private final LengthExtensionService service = new LengthExtensionService();

    @ParameterizedTest
    @CsvSource({
        "HEX, 9fe928711190e3749528d8e8c2827a8f7c559ee12631c22e3798e54225db3e0d, 5c878bf987ba739eaeaf6c1d2c5172843073c1279db3c8017f5d0d8ca6665c21",
        "HEX, 9FE928711190E3749528D8E8C2827A8F7C559EE12631C22E3798E54225DB3E0D, 5C878BF987BA739EAEAF6C1D2C5172843073C1279DB3C8017F5D0D8CA6665C21",
        "HEX, 9Fe928711190e3749528d8e8c2827a8f7c559ee12631c22e3798e54225db3e0d, 5c878bf987ba739eaeaf6c1d2c5172843073c1279db3c8017f5d0d8ca6665c21",
        "BASE64, n+kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0=, XIeL+Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE=",
        "BASE64, n+kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0, XIeL+Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE",
        "BASE64_URL, n-kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0=, XIeL-Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE=",
        "BASE64_URL, n-kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0, XIeL-Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE",
        "URL_PERCENT, %9F%E9%28q%11%90%E3t%95%28%D8%E8%C2%82z%8F%7CU%9E%E1%261%C2.7%98%E5B%25%DB%3E%0D, %5C%87%8B%F9%87%BAs%9E%AE%AFl%1D%2CQr%840s%C1%27%9D%B3%C8%01%7F%5D%0D%8C%A6f%5C%21"
    })
    void testDigestEncodingPipeline(
            DataEncoding encoding, String originalRepresentation, String expectedRepresentation) {
        String input = "  " + originalRepresentation + "  ";

        List<DigestInputValidator.Result> validations =
                List.of(
                        DigestInputValidator.validateAuto(HashAlgorithm.SHA256, input),
                        DigestInputValidator.validateExplicit(
                                HashAlgorithm.SHA256, encoding, input));

        for (DigestInputValidator.Result validation : validations) {
            assertEquals(DigestInputValidator.Status.VALID, validation.status());
            assertEquals(encoding, validation.encoding().orElseThrow());
            assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_DIGEST), validation.digestBytes());
            assertTrue(validation.candidates().contains(HashAlgorithm.SHA256));
            assertTrue(validation.decodingError().isEmpty());

            LengthExtensionRequest request =
                    LengthExtensionRequest.fromDigestBytes(
                            HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                            validation.digestBytes(),
                            4,
                            HexFormat.of().parseHex(APPEND_DATA));
            LengthExtensionResult result = service.extend(HashAlgorithm.SHA256, request);

            assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());
            assertArrayEquals(
                    HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());

            String actual =
                    DigestOutputFormatter.encodeMatching(
                            validation.encoding().orElseThrow(),
                            input,
                            result.extendedDigestBytes());
            assertEquals(expectedRepresentation, actual);
            assertArrayEquals(result.extendedDigestBytes(), BinaryCodec.decode(encoding, actual));
        }
    }

    @ParameterizedTest
    @CsvSource({
        "HEX, 5c878bf987ba739eaeaf6c1d2c5172843073c1279db3c8017f5d0d8ca6665c21",
        "BASE64, XIeL+Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE=",
        "BASE64_URL, XIeL-Ye6c56ur2wdLFFyhDBzwSeds8gBf10NjKZmXCE=",
        "URL_PERCENT, %5C%87%8B%F9%87%BAs%9E%AE%AFl%1D%2CQr%840s%C1%27%9D%B3%C8%01%7F%5D%0D%8C%A6f%5C%21"
    })
    void testIndependentDigestOutputEncoding(DataEncoding encoding, String expectedRepresentation) {
        DigestInputValidator.Result validation =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA256,
                        DataEncoding.BASE64,
                        "n+kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0=");
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                        validation.digestBytes(),
                        4,
                        HexFormat.of().parseHex(APPEND_DATA));
        LengthExtensionResult result = service.extend(HashAlgorithm.SHA256, request);

        String actual = BinaryCodec.encode(encoding, result.extendedDigestBytes());
        assertEquals(expectedRepresentation, actual);
        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_DIGEST), BinaryCodec.decode(encoding, actual));
    }

    @ParameterizedTest
    @CsvSource({
        "YsKMBnP1GNICgSYOujMbf3z0jemXn90RduqF3uOqDSM=, kubCjAMJ+hLDt5NQtteabjpGQbYF/imQXX8pXuPvUVM=, kubCjAMJ-hLDt5NQtteabjpGQbYF_imQXX8pXuPvUVM=",
        "YsKMBnP1GNICgSYOujMbf3z0jemXn90RduqF3uOqDSM, kubCjAMJ+hLDt5NQtteabjpGQbYF/imQXX8pXuPvUVM, kubCjAMJ-hLDt5NQtteabjpGQbYF_imQXX8pXuPvUVM"
    })
    void testAmbiguousBase64RepresentationOverride(
            String originalRepresentation, String expectedBase64, String expectedBase64Url) {
        DigestInputValidator.Result automatic =
                DigestInputValidator.validateAuto(HashAlgorithm.SHA256, originalRepresentation);
        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA256, DataEncoding.BASE64_URL, originalRepresentation);
        assertEquals(DigestInputValidator.Status.VALID, automatic.status());
        assertEquals(DigestInputValidator.Status.VALID, explicit.status());
        assertEquals(DataEncoding.BASE64, automatic.encoding().orElseThrow());
        assertEquals(DataEncoding.BASE64_URL, explicit.encoding().orElseThrow());
        assertArrayEquals(automatic.digestBytes(), explicit.digestBytes());
        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "62c28c0673f518d20281260eba331b7f7cf48de9979fdd1176ea85dee3aa0d23"),
                automatic.digestBytes());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest"),
                        automatic.digestBytes(),
                        6,
                        BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));
        LengthExtensionResult result = service.extend(HashAlgorithm.SHA256, request);
        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "92e6c28c0309fa12c3b79350b6d79a6e3a4641b605fe29905d7f295ee3ef5153"),
                result.extendedDigestBytes());

        String automaticOutput =
                DigestOutputFormatter.encodeMatching(
                        automatic.encoding().orElseThrow(),
                        originalRepresentation,
                        result.extendedDigestBytes());
        String explicitOutput =
                DigestOutputFormatter.encodeMatching(
                        explicit.encoding().orElseThrow(),
                        originalRepresentation,
                        result.extendedDigestBytes());
        assertEquals(expectedBase64, automaticOutput);
        assertEquals(expectedBase64Url, explicitOutput);
        assertArrayEquals(
                BinaryCodec.decode(DataEncoding.BASE64, automaticOutput),
                BinaryCodec.decode(DataEncoding.BASE64_URL, explicitOutput));
    }

    @ParameterizedTest
    @CsvSource({
        "HEX, 00ff806162, BASE64, /gBC, BASE64_URL",
        "BASE64, AP+AYWI=, BASE64_URL, _gBC, URL_PERCENT",
        "BASE64_URL, AP-AYWI=, URL_PERCENT, %FE%00B, HEX",
        "URL_PERCENT, %00%FF%80ab, HEX, fe0042, BASE64"
    })
    void testBinaryMessageInteroperability(
            DataEncoding originalEncoding,
            String originalText,
            DataEncoding appendEncoding,
            String appendText,
            DataEncoding outputEncoding) {
        DigestInputValidator.Result validation =
                DigestInputValidator.validateAuto(
                        HashAlgorithm.SHA256, "n-kocRGQ43SVKNjowoJ6j3xVnuEmMcIuN5jlQiXbPg0=");
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        byte[] original = BinaryCodec.decode(originalEncoding, originalText);
        byte[] append = BinaryCodec.decode(appendEncoding, appendText);
        assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_MESSAGE), original);
        assertArrayEquals(HexFormat.of().parseHex(APPEND_DATA), append);

        LengthExtensionResult result =
                service.extend(
                        HashAlgorithm.SHA256,
                        LengthExtensionRequest.fromDigestBytes(
                                original, validation.digestBytes(), 4, append));
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());
        String encoded = BinaryCodec.encode(outputEncoding, result.extendedMessage());
        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_MESSAGE),
                BinaryCodec.decode(outputEncoding, encoded));
    }
}
