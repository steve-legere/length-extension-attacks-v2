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

/** Exercises MD4 through the complete binary and textual application pipeline. */
class Md4EncodingInteroperabilityTest {

    // Independent OpenSSL reference: MD4(secret || message), secret = deadbeee (hex).
    private static final String ORIGINAL_HEX = "4ae3f850cfb4a2eaf1bd6a22cfecb8e8";
    private static final String EXTENDED_HEX = "ec2453e1592bc18c1f004453510db1ef";
    private static final String ORIGINAL_HEX_UPPER = "4AE3F850CFB4A2EAF1BD6A22CFECB8E8";
    private static final String EXTENDED_HEX_UPPER = "EC2453E1592BC18C1F004453510DB1EF";
    private static final String ORIGINAL_HEX_MIXED = "4Ae3f850cfb4a2eaf1bd6a22cfecb8e8";
    private static final String ORIGINAL_BASE64_UNPADDED = "SuP4UM+0ourxvWoiz+y46A";
    private static final String ORIGINAL_BASE64 = ORIGINAL_BASE64_UNPADDED + "==";
    private static final String EXTENDED_BASE64_UNPADDED = "7CRT4VkrwYwfAERTUQ2x7w";
    private static final String EXTENDED_BASE64 = EXTENDED_BASE64_UNPADDED + "==";
    private static final String ORIGINAL_BASE64_URL_UNPADDED = "SuP4UM-0ourxvWoiz-y46A";
    private static final String ORIGINAL_BASE64_URL = ORIGINAL_BASE64_URL_UNPADDED + "==";
    private static final String EXTENDED_BASE64_URL_UNPADDED = "7CRT4VkrwYwfAERTUQ2x7w";
    private static final String EXTENDED_BASE64_URL = EXTENDED_BASE64_URL_UNPADDED + "==";
    private static final String ORIGINAL_URL_PERCENT = "J%E3%F8P%CF%B4%A2%EA%F1%BDj%22%CF%EC%B8%E8";
    private static final String EXTENDED_URL_PERCENT = "%EC%24S%E1Y%2B%C1%8C%1F%00DSQ%0D%B1%EF";
    private static final String ORIGINAL_MESSAGE = "00ff806162";
    private static final String APPEND_DATA = "fe0042";
    private static final String EXTENDED_MESSAGE =
            "00ff80616280" + "00".repeat(46) + "4800000000000000" + "fe0042";

    // Second independent reference, secret = deadbeef (hex).
    // Its original digest has no characters distinguishing Base64 from Base64URL.
    private static final String AMBIGUOUS_ORIGINAL_HEX = "bbabe79247f17022a70c1b9fec9b2966";
    private static final String AMBIGUOUS_ORIGINAL_BASE64_UNPADDED = "u6vnkkfxcCKnDBuf7JspZg";
    private static final String AMBIGUOUS_ORIGINAL_BASE64 =
            AMBIGUOUS_ORIGINAL_BASE64_UNPADDED + "==";
    private static final String AMBIGUOUS_EXTENDED_HEX = "281f9ac9edf28833af7d6746a1f5a9bf";
    private static final String AMBIGUOUS_EXTENDED_BASE64_UNPADDED = "KB+aye3yiDOvfWdGofWpvw";
    private static final String AMBIGUOUS_EXTENDED_BASE64 =
            AMBIGUOUS_EXTENDED_BASE64_UNPADDED + "==";
    private static final String AMBIGUOUS_EXTENDED_BASE64_URL_UNPADDED = "KB-aye3yiDOvfWdGofWpvw";
    private static final String AMBIGUOUS_EXTENDED_BASE64_URL =
            AMBIGUOUS_EXTENDED_BASE64_URL_UNPADDED + "==";

    private final LengthExtensionService service = new LengthExtensionService();

    @ParameterizedTest
    @CsvSource({
        "HEX, " + ORIGINAL_HEX + ", " + EXTENDED_HEX,
        "HEX, " + ORIGINAL_HEX_UPPER + ", " + EXTENDED_HEX_UPPER,
        "HEX, " + ORIGINAL_HEX_MIXED + ", " + EXTENDED_HEX,
        "BASE64, " + ORIGINAL_BASE64 + ", " + EXTENDED_BASE64,
        "BASE64, " + ORIGINAL_BASE64_UNPADDED + ", " + EXTENDED_BASE64_UNPADDED,
        "BASE64_URL, " + ORIGINAL_BASE64_URL + ", " + EXTENDED_BASE64_URL,
        "BASE64_URL, " + ORIGINAL_BASE64_URL_UNPADDED + ", " + EXTENDED_BASE64_URL_UNPADDED,
        "URL_PERCENT, " + ORIGINAL_URL_PERCENT + ", " + EXTENDED_URL_PERCENT
    })
    void testDigestEncodingPipeline(
            DataEncoding encoding, String originalRepresentation, String expectedRepresentation) {
        String input = "  " + originalRepresentation + "  ";

        List<DigestInputValidator.Result> validations =
                List.of(
                        DigestInputValidator.validateAuto(HashAlgorithm.MD4, input),
                        DigestInputValidator.validateExplicit(HashAlgorithm.MD4, encoding, input));

        for (DigestInputValidator.Result validation : validations) {
            assertEquals(DigestInputValidator.Status.VALID, validation.status());
            assertEquals(encoding, validation.encoding().orElseThrow());
            assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_HEX), validation.digestBytes());
            assertEquals(List.of(HashAlgorithm.MD4, HashAlgorithm.MD5), validation.candidates());
            assertTrue(validation.decodingError().isEmpty());

            LengthExtensionRequest request =
                    LengthExtensionRequest.fromDigestBytes(
                            HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                            validation.digestBytes(),
                            4,
                            HexFormat.of().parseHex(APPEND_DATA));
            LengthExtensionResult result = service.extend(HashAlgorithm.MD4, request);

            assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());
            assertArrayEquals(HexFormat.of().parseHex(EXTENDED_HEX), result.extendedDigestBytes());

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
        "HEX, " + EXTENDED_HEX,
        "BASE64, " + EXTENDED_BASE64,
        "BASE64_URL, " + EXTENDED_BASE64_URL,
        "URL_PERCENT, " + EXTENDED_URL_PERCENT
    })
    void testIndependentDigestOutputEncoding(DataEncoding encoding, String expectedRepresentation) {
        DigestInputValidator.Result validation =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD4, DataEncoding.BASE64, ORIGINAL_BASE64);
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                        validation.digestBytes(),
                        4,
                        HexFormat.of().parseHex(APPEND_DATA));
        LengthExtensionResult result = service.extend(HashAlgorithm.MD4, request);

        String actual = BinaryCodec.encode(encoding, result.extendedDigestBytes());
        assertEquals(expectedRepresentation, actual);
        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_HEX), BinaryCodec.decode(encoding, actual));
    }

    @ParameterizedTest
    @CsvSource({
        AMBIGUOUS_ORIGINAL_BASE64
                + ", "
                + AMBIGUOUS_EXTENDED_BASE64
                + ", "
                + AMBIGUOUS_EXTENDED_BASE64_URL,
        AMBIGUOUS_ORIGINAL_BASE64_UNPADDED
                + ", "
                + AMBIGUOUS_EXTENDED_BASE64_UNPADDED
                + ", "
                + AMBIGUOUS_EXTENDED_BASE64_URL_UNPADDED
    })
    void testAmbiguousBase64RepresentationOverride(
            String originalRepresentation, String expectedBase64, String expectedBase64Url) {
        DigestInputValidator.Result automatic =
                DigestInputValidator.validateAuto(HashAlgorithm.MD4, originalRepresentation);
        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD4, DataEncoding.BASE64_URL, originalRepresentation);
        assertEquals(DigestInputValidator.Status.VALID, automatic.status());
        assertEquals(DigestInputValidator.Status.VALID, explicit.status());
        assertEquals(DataEncoding.BASE64, automatic.encoding().orElseThrow());
        assertEquals(DataEncoding.BASE64_URL, explicit.encoding().orElseThrow());
        assertArrayEquals(automatic.digestBytes(), explicit.digestBytes());
        assertArrayEquals(HexFormat.of().parseHex(AMBIGUOUS_ORIGINAL_HEX), automatic.digestBytes());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                        automatic.digestBytes(),
                        4,
                        HexFormat.of().parseHex(APPEND_DATA));
        LengthExtensionResult result = service.extend(HashAlgorithm.MD4, request);
        assertArrayEquals(
                HexFormat.of().parseHex(AMBIGUOUS_EXTENDED_HEX), result.extendedDigestBytes());
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());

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
                DigestInputValidator.validateAuto(HashAlgorithm.MD4, ORIGINAL_BASE64_URL);
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        byte[] original = BinaryCodec.decode(originalEncoding, originalText);
        byte[] append = BinaryCodec.decode(appendEncoding, appendText);
        assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_MESSAGE), original);
        assertArrayEquals(HexFormat.of().parseHex(APPEND_DATA), append);

        LengthExtensionResult result =
                service.extend(
                        HashAlgorithm.MD4,
                        LengthExtensionRequest.fromDigestBytes(
                                original, validation.digestBytes(), 4, append));
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_HEX), result.extendedDigestBytes());
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());
        String encoded = BinaryCodec.encode(outputEncoding, result.extendedMessage());
        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_MESSAGE),
                BinaryCodec.decode(outputEncoding, encoded));
    }
}
