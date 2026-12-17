package logic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Stream;
import model.DataEncoding;
import model.HashAlgorithm;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

class EncodingInteroperabilityTest {

    private static final String ORIGINAL_DIGEST = "912679331fa3047d4ddd866c03e3056f";

    private static final String EXTENDED_DIGEST = "50e5297800ba819586a8998b88fc344c";

    private static final String EXTENDED_HEX =
            "00ff80616280" + "00".repeat(46) + "4800000000000000" + "fe0042";

    private final LengthExtensionService service = new LengthExtensionService();

    /**
     * Generates every combination of binary-safe original message, appended data, and output
     * encodings.
     *
     * @return encoding combinations (total # is # of encoding schemes cubed) and their reference
     *     values
     */
    private static Stream<Arguments> encodingCombinations() {

        Map<DataEncoding, String> originalInputs =
                Map.of(
                        DataEncoding.HEX, "00ff806162",
                        DataEncoding.BASE64, "AP+AYWI=",
                        DataEncoding.BASE64_URL, "AP-AYWI=",
                        DataEncoding.URL_PERCENT, "%00%FF%80ab");

        Map<DataEncoding, String> appendInputs =
                Map.of(
                        DataEncoding.HEX, "fe0042",
                        DataEncoding.BASE64, "/gBC",
                        DataEncoding.BASE64_URL, "_gBC",
                        DataEncoding.URL_PERCENT, "%FE%00B");

        Map<DataEncoding, String> expectedOutputs =
                Map.of(
                        DataEncoding.HEX,
                        EXTENDED_HEX,
                        DataEncoding.BASE64,
                        "AP+AYWK" + "A".repeat(62) + "EgAAAAAAAAA/gBC",
                        DataEncoding.BASE64_URL,
                        "AP-AYWK" + "A".repeat(62) + "EgAAAAAAAAA_gBC",
                        DataEncoding.URL_PERCENT,
                        "%00%FF%80ab%80" + "%00".repeat(46) + "H" + "%00".repeat(7) + "%FE%00B");

        Stream.Builder<Arguments> combinations = Stream.builder();

        for (var original : originalInputs.entrySet()) {
            for (var append : appendInputs.entrySet()) {
                for (var output : expectedOutputs.entrySet()) {

                    combinations.add(
                            Arguments.of(
                                    original.getKey(),
                                    original.getValue(),
                                    append.getKey(),
                                    append.getValue(),
                                    output.getKey(),
                                    output.getValue()));
                }
            }
        }

        return combinations.build();
    }

    @ParameterizedTest(name = "{0} + {2} -> {4}")
    @MethodSource("encodingCombinations")
    void testEncodingInteroperability(
            DataEncoding originalEncoding,
            String originalText,
            DataEncoding appendEncoding,
            String appendText,
            DataEncoding outputEncoding,
            String expectedOutput) {

        byte[] originalMessage = BinaryCodec.decode(originalEncoding, originalText);

        byte[] appendData = BinaryCodec.decode(appendEncoding, appendText);

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage, HexFormat.of().parseHex(ORIGINAL_DIGEST), 4, appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        byte[] extendedMessage = result.extendedMessage();

        String encodedOutput = BinaryCodec.encode(outputEncoding, extendedMessage);

        // Validate the underlying binary message.
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_HEX), extendedMessage);

        // Validate the cryptographic result.
        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());

        // Validate the exact textual output.
        assertEquals(expectedOutput, encodedOutput);

        // Verify that decoding the output recovers the original bytes.
        assertArrayEquals(extendedMessage, BinaryCodec.decode(outputEncoding, encodedOutput));
    }

    @Test
    void testMixedUtf8AndUrlPercentInput() {

        byte[] originalMessage = BinaryCodec.decode(DataEncoding.UTF8, "Aé");

        byte[] appendData = BinaryCodec.decode(DataEncoding.URL_PERCENT, "%00%FF");

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage,
                        HexFormat.of().parseHex("cb2f3604935d43240d03c2c4ca2628a1"),
                        4,
                        appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        String expectedOutput = "A%C3%A9%80" + "%00".repeat(48) + "8" + "%00".repeat(7) + "%00%FF";

        assertArrayEquals(
                HexFormat.of().parseHex("1453e9578ba728b9d8fe740d36c98cc2"),
                result.extendedDigestBytes());

        assertEquals(
                expectedOutput,
                BinaryCodec.encode(DataEncoding.URL_PERCENT, result.extendedMessage()));
    }

    @Test
    void testInvalidUtf8Output() {

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.HEX, "00ff806162"),
                        HexFormat.of().parseHex(ORIGINAL_DIGEST),
                        4,
                        BinaryCodec.decode(DataEncoding.HEX, "fe0042"));

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        assertThrows(
                IllegalArgumentException.class,
                () -> BinaryCodec.encode(DataEncoding.UTF8, result.extendedMessage()));
    }

    @ParameterizedTest
    @EnumSource(
            value = DataEncoding.class,
            names = {"HEX", "BASE64", "BASE64_URL", "URL_PERCENT"})
    void testUtf8Baseline(DataEncoding outputEncoding) {

        byte[] originalMessage = BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest");

        byte[] appendData = BinaryCodec.decode(DataEncoding.UTF8, "0123456789");

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage,
                        HexFormat.of().parseHex("1a97fb6b822bd7dde9fed7e62e0d3869"),
                        6,
                        appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        String expectedOutput =
                switch (outputEncoding) {
                    case HEX ->
                            "546869734973415465737480"
                                    + "00".repeat(38)
                                    + "8800000000000000"
                                    + "30313233343536373839";

                    case BASE64, BASE64_URL ->
                            "VGhpc0lzQVRlc3SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                    + "AAAAAAAAAAAAAAAAAAACIAAAAAAAAADAxMjM0NTY3ODk=";

                    case URL_PERCENT ->
                            "ThisIsATest%80"
                                    + "%00".repeat(38)
                                    + "%88"
                                    + "%00".repeat(7)
                                    + "0123456789";

                    case UTF8 ->
                            throw new IllegalArgumentException(
                                    "UTF-8 cannot represent this test vector");
                };

        assertEquals(68, result.extendedMessage().length);

        assertArrayEquals(
                HexFormat.of().parseHex("b8b0d4f80f80f56cb001196674c1d3d2"),
                result.extendedDigestBytes());

        assertEquals(expectedOutput, BinaryCodec.encode(outputEncoding, result.extendedMessage()));

        assertArrayEquals(
                result.extendedMessage(), BinaryCodec.decode(outputEncoding, expectedOutput));
    }

    @ParameterizedTest
    @EnumSource(
            value = DataEncoding.class,
            names = {"BASE64", "BASE64_URL"})
    void testUnpaddedBase64Interoperability(DataEncoding encoding) {

        String originalText =
                switch (encoding) {
                    case BASE64 -> "AP+AYWI";
                    case BASE64_URL -> "AP-AYWI";
                    default -> throw new IllegalArgumentException("Expected a Base64 encoding");
                };

        byte[] originalMessage = BinaryCodec.decode(encoding, originalText);

        byte[] appendData = BinaryCodec.decode(DataEncoding.HEX, "fe0042");

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage, HexFormat.of().parseHex(ORIGINAL_DIGEST), 4, appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_HEX), result.extendedMessage());

        assertArrayEquals(HexFormat.of().parseHex(EXTENDED_DIGEST), result.extendedDigestBytes());
    }

    @ParameterizedTest
    @CsvSource({
        "HEX, b8b0d4f80f80f56cb001196674c1d3d2",
        "BASE64, uLDU+A+A9WywARlmdMHT0g==",
        "BASE64_URL, uLDU-A-A9WywARlmdMHT0g==",
        "URL_PERCENT, %B8%B0%D4%F8%0F%80%F5l%B0%01%19ft%C1%D3%D2"
    })
    void testDigestOutputEncoding(DataEncoding encoding, String expectedDigest) {

        byte[] originalMessage = BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest");

        byte[] appendData = BinaryCodec.decode(DataEncoding.UTF8, "0123456789");

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage,
                        HexFormat.of().parseHex("1a97fb6b822bd7dde9fed7e62e0d3869"),
                        6,
                        appendData);

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        byte[] extendedDigest = result.extendedDigestBytes();

        assertArrayEquals(
                HexFormat.of().parseHex("b8b0d4f80f80f56cb001196674c1d3d2"), extendedDigest);

        String encodedDigest = BinaryCodec.encode(encoding, extendedDigest);

        // Validate the exact textual representation.
        assertEquals(expectedDigest, encodedDigest);

        // Verify that decoding recovers the original digest bytes.
        assertArrayEquals(extendedDigest, BinaryCodec.decode(encoding, encodedDigest));
    }

    @ParameterizedTest
    @CsvSource({
        "HEX, 1a97fb6b822bd7dde9fed7e62e0d3869, b8b0d4f80f80f56cb001196674c1d3d2",
        "HEX, 1A97FB6B822BD7DDE9FED7E62E0D3869, B8B0D4F80F80F56CB001196674C1D3D2",
        "HEX, 1a97FB6B822bd7DDE9fed7E62e0d3869, b8b0d4f80f80f56cb001196674c1d3d2",
        "BASE64, Gpf7a4Ir193p/tfmLg04aQ==, uLDU+A+A9WywARlmdMHT0g==",
        "BASE64, Gpf7a4Ir193p/tfmLg04aQ, uLDU+A+A9WywARlmdMHT0g",
        "BASE64_URL, Gpf7a4Ir193p_tfmLg04aQ==, uLDU-A-A9WywARlmdMHT0g==",
        "BASE64_URL, Gpf7a4Ir193p_tfmLg04aQ, uLDU-A-A9WywARlmdMHT0g",
        "URL_PERCENT, %1A%97%FBk%82%2B%D7%DD%E9%FE%D7%E6.%0D8i, %B8%B0%D4%F8%0F%80%F5l%B0%01%19ft%C1%D3%D2",
        "URL_PERCENT, %1a%97%fb%6b%82%2b%d7%dd%e9%fe%d7%e6%2e%0d%38%69, %B8%B0%D4%F8%0F%80%F5l%B0%01%19ft%C1%D3%D2"
    })
    void testDigestEncodingPipeline(
            DataEncoding expectedEncoding,
            String originalRepresentation,
            String expectedRepresentation) {

        // Surround the digest with whitespace to verify normalization
        // throughout the complete validation and formatting pipeline.
        String input = "  " + originalRepresentation + "  ";

        DigestInputValidator.Result[] validations = {
            DigestInputValidator.validateAuto(HashAlgorithm.MD5, input),
            DigestInputValidator.validateExplicit(HashAlgorithm.MD5, expectedEncoding, input)
        };

        byte[] expectedOriginalDigest = HexFormat.of().parseHex("1a97fb6b822bd7dde9fed7e62e0d3869");

        byte[] expectedExtendedDigest = HexFormat.of().parseHex("b8b0d4f80f80f56cb001196674c1d3d2");

        byte[] expectedExtendedMessage =
                HexFormat.of()
                        .parseHex(
                                "546869734973415465737480"
                                        + "00".repeat(38)
                                        + "8800000000000000"
                                        + "30313233343536373839");

        for (DigestInputValidator.Result validation : validations) {

            // Verify digest encoding identification and decoding.
            assertEquals(DigestInputValidator.Status.VALID, validation.status());

            assertEquals(expectedEncoding, validation.encoding().orElseThrow());

            assertArrayEquals(expectedOriginalDigest, validation.digestBytes());

            assertTrue(validation.candidates().contains(HashAlgorithm.MD5));

            // Construct a request using the validated binary digest.
            LengthExtensionRequest request =
                    LengthExtensionRequest.fromDigestBytes(
                            BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest"),
                            validation.digestBytes(),
                            6,
                            BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));

            // Perform the cryptographic operation.
            LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

            assertArrayEquals(expectedExtendedMessage, result.extendedMessage());

            assertArrayEquals(expectedExtendedDigest, result.extendedDigestBytes());

            // Match the original digest representation.
            String actualRepresentation =
                    DigestOutputFormatter.encodeMatching(
                            validation.encoding().orElseThrow(),
                            input,
                            result.extendedDigestBytes());

            assertEquals(expectedRepresentation, actualRepresentation);

            // Verify that output formatting preserves the digest bytes.
            assertArrayEquals(
                    expectedExtendedDigest,
                    BinaryCodec.decode(expectedEncoding, actualRepresentation));
        }
    }

    @Test
    void testAmbiguousBase64RepresentationOverride() {

        String originalRepresentation = "QwphNeTugfrdJRuVWp5oUQ==";

        DigestInputValidator.Result automatic =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, originalRepresentation);

        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD5, DataEncoding.BASE64_URL, originalRepresentation);

        assertEquals(DigestInputValidator.Status.VALID, automatic.status());

        assertEquals(DigestInputValidator.Status.VALID, explicit.status());

        // Automatic detection prefers standard Base64 when
        // neither URL-safe alphabet character is present.
        assertEquals(DataEncoding.BASE64, automatic.encoding().orElseThrow());

        assertEquals(DataEncoding.BASE64_URL, explicit.encoding().orElseThrow());

        // Both interpretations represent identical binary digests.
        assertArrayEquals(automatic.digestBytes(), explicit.digestBytes());

        assertArrayEquals(
                HexFormat.of().parseHex("430a6135e4ee81fadd251b955a9e6851"),
                automatic.digestBytes());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest7"),
                        automatic.digestBytes(),
                        6,
                        BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        assertArrayEquals(
                HexFormat.of().parseHex("013da0700bf566fe4e4ccdbafb3ef64d"),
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

        // The original representation is ambiguous, but the extended
        // digest requires different alphabet characters.
        assertEquals("AT2gcAv1Zv5OTM26+z72TQ==", automaticOutput);

        assertEquals("AT2gcAv1Zv5OTM26-z72TQ==", explicitOutput);

        assertArrayEquals(
                BinaryCodec.decode(DataEncoding.BASE64, automaticOutput),
                BinaryCodec.decode(DataEncoding.BASE64_URL, explicitOutput));
    }
}
