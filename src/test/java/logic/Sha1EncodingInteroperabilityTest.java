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

class Sha1EncodingInteroperabilityTest {

    private static final String ORIGINAL_DIGEST = "592a88e8173e3ff24d6ca83dbd69558df3b4cf45";

    private static final String EXTENDED_DIGEST = "f9ff7e66d8d7d407bb326537bdc937d60bcf9913";

    private static final String ORIGINAL_MESSAGE = "00ff806162";

    private static final String APPEND_DATA = "fe0042";

    private static final String EXTENDED_MESSAGE =
            "00ff80616280" + "00".repeat(46) + "0000000000000048" + "fe0042";

    private final LengthExtensionService service = new LengthExtensionService();

    @ParameterizedTest
    @CsvSource({
        "HEX, 592a88e8173e3ff24d6ca83dbd69558df3b4cf45, f9ff7e66d8d7d407bb326537bdc937d60bcf9913",
        "HEX, 592A88E8173E3FF24D6CA83DBD69558DF3B4CF45, F9FF7E66D8D7D407BB326537BDC937D60BCF9913",
        "HEX, 592A88e8173E3ff24d6CA83dbd69558DF3b4CF45, f9ff7e66d8d7d407bb326537bdc937d60bcf9913",
        "BASE64, WSqI6Bc+P/JNbKg9vWlVjfO0z0U=, +f9+ZtjX1Ae7MmU3vck31gvPmRM=",
        "BASE64, WSqI6Bc+P/JNbKg9vWlVjfO0z0U, +f9+ZtjX1Ae7MmU3vck31gvPmRM",
        "BASE64_URL, WSqI6Bc-P_JNbKg9vWlVjfO0z0U=, -f9-ZtjX1Ae7MmU3vck31gvPmRM=",
        "BASE64_URL, WSqI6Bc-P_JNbKg9vWlVjfO0z0U, -f9-ZtjX1Ae7MmU3vck31gvPmRM",
        "URL_PERCENT, Y%2A%88%E8%17%3E%3F%F2Ml%A8%3D%BDiU%8D%F3%B4%CFE, %F9%FF~f%D8%D7%D4%07%BB2e7%BD%C97%D6%0B%CF%99%13"
    })
    void testDigestEncodingPipeline(
            DataEncoding encoding, String originalRepresentation, String expectedRepresentation) {

        String input = "  " + originalRepresentation + "  ";

        List<DigestInputValidator.Result> validations =
                List.of(
                        DigestInputValidator.validateAuto(HashAlgorithm.SHA1, input),
                        DigestInputValidator.validateExplicit(HashAlgorithm.SHA1, encoding, input));

        for (DigestInputValidator.Result validation : validations) {

            assertEquals(DigestInputValidator.Status.VALID, validation.status());

            assertEquals(encoding, validation.encoding().orElseThrow());

            assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_DIGEST), validation.digestBytes());

            assertTrue(validation.candidates().contains(HashAlgorithm.SHA1));

            assertTrue(validation.decodingError().isEmpty());

            LengthExtensionRequest request =
                    LengthExtensionRequest.fromDigestBytes(
                            HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                            validation.digestBytes(),
                            4,
                            HexFormat.of().parseHex(APPEND_DATA));

            LengthExtensionResult result = service.extend(HashAlgorithm.SHA1, request);

            assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());

            assertArrayEquals(
                    HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());

            String actualRepresentation =
                    DigestOutputFormatter.encodeMatching(
                            validation.encoding().orElseThrow(),
                            input,
                            result.extendedDigestBytes());

            assertEquals(expectedRepresentation, actualRepresentation);

            assertArrayEquals(
                    result.extendedDigestBytes(),
                    BinaryCodec.decode(encoding, actualRepresentation));
        }
    }

    @ParameterizedTest
    @CsvSource({
        "HEX, f9ff7e66d8d7d407bb326537bdc937d60bcf9913",
        "BASE64, +f9+ZtjX1Ae7MmU3vck31gvPmRM=",
        "BASE64_URL, -f9-ZtjX1Ae7MmU3vck31gvPmRM=",
        "URL_PERCENT, %F9%FF~f%D8%D7%D4%07%BB2e7%BD%C97%D6%0B%CF%99%13"
    })
    void testIndependentDigestOutputEncoding(
            DataEncoding outputEncoding, String expectedRepresentation) {

        DigestInputValidator.Result validation =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA1, DataEncoding.BASE64, "WSqI6Bc+P/JNbKg9vWlVjfO0z0U=");

        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                        validation.digestBytes(),
                        4,
                        HexFormat.of().parseHex(APPEND_DATA));

        LengthExtensionResult result = service.extend(HashAlgorithm.SHA1, request);

        String encodedDigest = BinaryCodec.encode(outputEncoding, result.extendedDigestBytes());

        assertEquals(expectedRepresentation, encodedDigest);

        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_DIGEST),
                BinaryCodec.decode(outputEncoding, encodedDigest));
    }

    @ParameterizedTest
    @CsvSource({
        "pmQVbmXjWjtg4JSjTfT2ZdOwAZg=, VvQmyrmI/YuvAV/MDA2QkzZDGrQ=, VvQmyrmI_YuvAV_MDA2QkzZDGrQ=",
        "pmQVbmXjWjtg4JSjTfT2ZdOwAZg, VvQmyrmI/YuvAV/MDA2QkzZDGrQ, VvQmyrmI_YuvAV_MDA2QkzZDGrQ"
    })
    void testAmbiguousBase64RepresentationOverride(
            String originalRepresentation, String expectedBase64, String expectedBase64Url) {

        DigestInputValidator.Result automatic =
                DigestInputValidator.validateAuto(HashAlgorithm.SHA1, originalRepresentation);

        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA1, DataEncoding.BASE64_URL, originalRepresentation);

        assertEquals(DigestInputValidator.Status.VALID, automatic.status());

        assertEquals(DigestInputValidator.Status.VALID, explicit.status());

        assertEquals(DataEncoding.BASE64, automatic.encoding().orElseThrow());

        assertEquals(DataEncoding.BASE64_URL, explicit.encoding().orElseThrow());

        assertArrayEquals(automatic.digestBytes(), explicit.digestBytes());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest"),
                        automatic.digestBytes(),
                        6,
                        BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));

        LengthExtensionResult result = service.extend(HashAlgorithm.SHA1, request);

        assertArrayEquals(
                HexFormat.of().parseHex("56f426cab988fd8baf015fcc0c0d909336431ab4"),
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
                        HashAlgorithm.SHA1, "WSqI6Bc-P_JNbKg9vWlVjfO0z0U=");

        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        byte[] originalMessage = BinaryCodec.decode(originalEncoding, originalText);

        byte[] appendData = BinaryCodec.decode(appendEncoding, appendText);

        assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_MESSAGE), originalMessage);

        assertArrayEquals(HexFormat.of().parseHex(APPEND_DATA), appendData);

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage, validation.digestBytes(), 4, appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.SHA1, request);

        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());

        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_MESSAGE), result.extendedMessage());

        String encodedMessage = BinaryCodec.encode(outputEncoding, result.extendedMessage());

        assertArrayEquals(
                HexFormat.of().parseHex(EXTENDED_MESSAGE),
                BinaryCodec.decode(outputEncoding, encodedMessage));
    }
}
