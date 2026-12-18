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

/** Exercises SHA-512 through the complete binary and textual application pipeline. */
class Sha512EncodingInteroperabilityTest {

    // Independent reference: SHA-512(secret || message), secret = deadbeee (hex).
    private static final String ORIGINAL_HEX =
            "adfd616816cde912a871edc32f880aa48313f74ecdd6cec4baf8c74ff8dae10d2965d6273c61"
                    + "14bd18ca6631a4ec1ffbba1f8c12a18a710a6574996ba9ff738d";
    private static final String EXTENDED_HEX =
            "70a04ef1f24853c2ed2a7858f2f2a5aab8633debdfe0959a0cb84960ec7f1c97dd11f40e334c"
                    + "02fdde801c269371c4c759a54d17e738285fce2eb96dee047076";
    private static final String ORIGINAL_HEX_UPPER =
            "ADFD616816CDE912A871EDC32F880AA48313F74ECDD6CEC4BAF8C74FF8DAE10D2965D6273C61"
                    + "14BD18CA6631A4EC1FFBBA1F8C12A18A710A6574996BA9FF738D";
    private static final String EXTENDED_HEX_UPPER =
            "70A04EF1F24853C2ED2A7858F2F2A5AAB8633DEBDFE0959A0CB84960EC7F1C97DD11F40E334C"
                    + "02FDDE801C269371C4C759A54D17E738285FCE2EB96DEE047076";
    private static final String ORIGINAL_HEX_MIXED =
            "Adfd616816cde912a871edc32f880aa48313f74ecdd6cec4baf8c74ff8dae10d2965d6273c61"
                    + "14bd18ca6631a4ec1ffbba1f8c12a18a710a6574996ba9ff738d";
    private static final String ORIGINAL_BASE64_UNPADDED =
            "rf1haBbN6RKoce3DL4gKpIMT907N1s7EuvjHT/ja4Q0pZdYnPGEUvRjKZjGk7B/7uh+MEqGKcQpl"
                    + "dJlrqf9zjQ";
    private static final String ORIGINAL_BASE64 = ORIGINAL_BASE64_UNPADDED + "==";
    private static final String EXTENDED_BASE64_UNPADDED =
            "cKBO8fJIU8LtKnhY8vKlqrhjPevf4JWaDLhJYOx/HJfdEfQOM0wC/d6AHCaTccTHWaVNF+c4KF/O"
                    + "Lrlt7gRwdg";
    private static final String EXTENDED_BASE64 = EXTENDED_BASE64_UNPADDED + "==";
    private static final String ORIGINAL_BASE64_URL_UNPADDED =
            "rf1haBbN6RKoce3DL4gKpIMT907N1s7EuvjHT_ja4Q0pZdYnPGEUvRjKZjGk7B_7uh-MEqGKcQpl"
                    + "dJlrqf9zjQ";
    private static final String ORIGINAL_BASE64_URL = ORIGINAL_BASE64_URL_UNPADDED + "==";
    private static final String EXTENDED_BASE64_URL_UNPADDED =
            "cKBO8fJIU8LtKnhY8vKlqrhjPevf4JWaDLhJYOx_HJfdEfQOM0wC_d6AHCaTccTHWaVNF-c4KF_O"
                    + "Lrlt7gRwdg";
    private static final String EXTENDED_BASE64_URL = EXTENDED_BASE64_URL_UNPADDED + "==";
    private static final String ORIGINAL_URL_PERCENT =
            "%AD%FDah%16%CD%E9%12%A8q%ED%C3%2F%88%0A%A4%83%13%F7N%CD%D6%CE%C4%BA%F8%C7O%F"
                    + "8%DA%E1%0D%29e%D6%27%3Ca%14%BD%18%CAf1%A4%EC%1F%FB%BA%1F%8C%12%A1%8Aq%0Aet%9"
                    + "9k%A9%FFs%8D";
    private static final String EXTENDED_URL_PERCENT =
            "p%A0N%F1%F2HS%C2%ED%2AxX%F2%F2%A5%AA%B8c%3D%EB%DF%E0%95%9A%0C%B8I%60%EC%7F%1"
                    + "C%97%DD%11%F4%0E3L%02%FD%DE%80%1C%26%93q%C4%C7Y%A5M%17%E78%28_%CE.%B9m%EE%04"
                    + "pv";
    private static final String ORIGINAL_MESSAGE = "00ff806162";
    private static final String APPEND_DATA = "fe0042";
    private static final String EXTENDED_MESSAGE =
            "00ff80616280" + "00".repeat(102) + "00000000000000000000000000000048" + "fe0042";

    // Second independent reference, secret = deadbeef (hex).
    // Its original digest has no characters distinguishing Base64 from Base64URL.
    private static final String AMBIGUOUS_ORIGINAL_HEX =
            "666868386f49baff0128ab12ca3b4b725988dc96d34f0a26f20089a47b08b147305dcf2e1831"
                    + "03cf18f81405414e2743c504f5bb8252e00d212e2ab893831654";
    private static final String AMBIGUOUS_ORIGINAL_BASE64_UNPADDED =
            "ZmhoOG9Juv8BKKsSyjtLclmI3JbTTwom8gCJpHsIsUcwXc8uGDEDzxj4FAVBTidDxQT1u4JS4A0h"
                    + "Liq4k4MWVA";
    private static final String AMBIGUOUS_ORIGINAL_BASE64 =
            AMBIGUOUS_ORIGINAL_BASE64_UNPADDED + "==";
    private static final String AMBIGUOUS_EXTENDED_HEX =
            "d8e0727dffad6ac565043854a01e970c0ec9efea908bf98220ddb2f26e5718ec00ff0c261341"
                    + "34c9b1be33f2149d33acb4a37f15ea2ea95db7bce94bd48fd3b6";
    private static final String AMBIGUOUS_EXTENDED_BASE64_UNPADDED =
            "2OByff+tasVlBDhUoB6XDA7J7+qQi/mCIN2y8m5XGOwA/wwmE0E0ybG+M/IUnTOstKN/FeouqV23"
                    + "vOlL1I/Ttg";
    private static final String AMBIGUOUS_EXTENDED_BASE64 =
            AMBIGUOUS_EXTENDED_BASE64_UNPADDED + "==";
    private static final String AMBIGUOUS_EXTENDED_BASE64_URL_UNPADDED =
            "2OByff-tasVlBDhUoB6XDA7J7-qQi_mCIN2y8m5XGOwA_wwmE0E0ybG-M_IUnTOstKN_FeouqV23"
                    + "vOlL1I_Ttg";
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
                        DigestInputValidator.validateAuto(HashAlgorithm.SHA512, input),
                        DigestInputValidator.validateExplicit(
                                HashAlgorithm.SHA512, encoding, input));

        for (DigestInputValidator.Result validation : validations) {
            assertEquals(DigestInputValidator.Status.VALID, validation.status());
            assertEquals(encoding, validation.encoding().orElseThrow());
            assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_HEX), validation.digestBytes());
            assertEquals(List.of(HashAlgorithm.SHA512), validation.candidates());
            assertTrue(validation.decodingError().isEmpty());

            LengthExtensionRequest request =
                    LengthExtensionRequest.fromDigestBytes(
                            HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                            validation.digestBytes(),
                            4,
                            HexFormat.of().parseHex(APPEND_DATA));
            LengthExtensionResult result = service.extend(HashAlgorithm.SHA512, request);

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
                        HashAlgorithm.SHA512, DataEncoding.BASE64, ORIGINAL_BASE64);
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        HexFormat.of().parseHex(ORIGINAL_MESSAGE),
                        validation.digestBytes(),
                        4,
                        HexFormat.of().parseHex(APPEND_DATA));
        LengthExtensionResult result = service.extend(HashAlgorithm.SHA512, request);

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
                DigestInputValidator.validateAuto(HashAlgorithm.SHA512, originalRepresentation);
        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA512, DataEncoding.BASE64_URL, originalRepresentation);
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
        LengthExtensionResult result = service.extend(HashAlgorithm.SHA512, request);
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
                DigestInputValidator.validateAuto(HashAlgorithm.SHA512, ORIGINAL_BASE64_URL);
        assertEquals(DigestInputValidator.Status.VALID, validation.status());

        byte[] original = BinaryCodec.decode(originalEncoding, originalText);
        byte[] append = BinaryCodec.decode(appendEncoding, appendText);
        assertArrayEquals(HexFormat.of().parseHex(ORIGINAL_MESSAGE), original);
        assertArrayEquals(HexFormat.of().parseHex(APPEND_DATA), append);

        LengthExtensionResult result =
                service.extend(
                        HashAlgorithm.SHA512,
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
