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
}
