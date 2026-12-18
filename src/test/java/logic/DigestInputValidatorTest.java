package logic;

import static logic.DigestInputValidator.Status.INCORRECT_LENGTH;
import static logic.DigestInputValidator.Status.VALID;
import static model.HashAlgorithm.*;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import model.DataEncoding;
import model.HashAlgorithm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class DigestInputValidatorTest {

    private static final String REFERENCE_DIGEST = "912679331fa3047d4ddd866c03e3056f";
    private static final String SHA512_REFERENCE_DIGEST =
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    private static final String MD4_REFERENCE_DIGEST = "a448017aaf21d8525fc10ae87aa6729d";

    @ParameterizedTest
    @CsvSource({
        "912679331fa3047d4ddd866c03e3056f, HEX",
        "kSZ5Mx+jBH1N3YZsA+MFbw==, BASE64",
        "kSZ5Mx+jBH1N3YZsA+MFbw, BASE64",
        "kSZ5Mx-jBH1N3YZsA-MFbw==, BASE64_URL",
        "kSZ5Mx-jBH1N3YZsA-MFbw, BASE64_URL",
        "%91%26y3%1F%A3%04%7DM%DD%86l%03%E3%05o, URL_PERCENT"
    })
    void testValidDigestInput(String text, DataEncoding expectedEncoding) {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        assertEquals(DigestInputValidator.Status.VALID, result.status());

        assertEquals(Optional.of(expectedEncoding), result.encoding());

        assertArrayEquals(HexFormat.of().parseHex(REFERENCE_DIGEST), result.digestBytes());

        assertEquals(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4), result.candidates());

        assertTrue(result.decodingError().isEmpty());
    }

    @ParameterizedTest
    @CsvSource({"abc, HEX", "SGVsbG8===, BASE64", "abc%20%GG, URL_PERCENT"})
    void testInvalidRepresentation(String text, DataEncoding expectedEncoding) {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        assertEquals(DigestInputValidator.Status.INVALID_REPRESENTATION, result.status());

        assertEquals(Optional.of(expectedEncoding), result.encoding());

        assertEquals(0, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isPresent());
    }

    @ParameterizedTest
    @ValueSource(strings = {"abc%2", "ＡＢ"})
    void testUnrecognizedEncoding(String text) {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        assertEquals(DigestInputValidator.Status.UNRECOGNIZED_ENCODING, result.status());

        assertTrue(result.encoding().isEmpty());
        assertEquals(0, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "\t"})
    void testEmptyDigestInput(String text) {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        assertEquals(DigestInputValidator.Status.EMPTY, result.status());

        assertTrue(result.encoding().isEmpty());
        assertEquals(0, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isEmpty());
    }

    @Test
    void testIncorrectLengthWithoutFallback() {
        String text = "A".repeat(22);

        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        assertEquals(DigestInputValidator.Status.INCORRECT_LENGTH, result.status());

        assertEquals(Optional.of(DataEncoding.HEX), result.encoding());

        assertArrayEquals(HexFormat.of().parseHex(text), result.digestBytes());

        assertEquals(11, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isEmpty());
    }

    @Test
    void testSingleLayerValidation() {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, "SGVsbG8%3D");

        assertEquals(DigestInputValidator.Status.INCORRECT_LENGTH, result.status());

        assertEquals(Optional.of(DataEncoding.URL_PERCENT), result.encoding());

        assertArrayEquals("SGVsbG8=".getBytes(StandardCharsets.US_ASCII), result.digestBytes());

        assertTrue(result.candidates().isEmpty());
    }

    @Test
    void testWhitespaceNormalization() {
        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(
                        HashAlgorithm.MD5, "  " + REFERENCE_DIGEST + "\t");

        assertEquals(DigestInputValidator.Status.VALID, result.status());

        assertArrayEquals(HexFormat.of().parseHex(REFERENCE_DIGEST), result.digestBytes());
    }

    @Test
    void testNullInputs() {
        assertThrows(
                NullPointerException.class,
                () -> DigestInputValidator.validateAuto(null, REFERENCE_DIGEST));

        assertThrows(
                NullPointerException.class,
                () -> DigestInputValidator.validateAuto(HashAlgorithm.MD5, null));
    }

    @Test
    void testResultDefensiveCopying() {
        byte[] digest = HexFormat.of().parseHex(REFERENCE_DIGEST);

        List<HashAlgorithm> candidates =
                new ArrayList<>(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4));

        DigestInputValidator.Result result =
                new DigestInputValidator.Result(
                        DigestInputValidator.Status.VALID,
                        Optional.of(DataEncoding.HEX),
                        digest,
                        candidates,
                        Optional.empty());

        // Attempt to modify the original components.
        digest[0] = 0x00;
        candidates.clear();

        // Attempt to modify the digest through its accessor.
        result.digestBytes()[0] = 0x00;

        assertArrayEquals(HexFormat.of().parseHex(REFERENCE_DIGEST), result.digestBytes());

        assertEquals(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4), result.candidates());

        assertThrows(UnsupportedOperationException.class, () -> result.candidates().clear());
    }

    @ParameterizedTest
    @CsvSource({
        "912679331fa3047d4ddd866c03e3056f, HEX",
        "kSZ5Mx+jBH1N3YZsA+MFbw==, BASE64",
        "kSZ5Mx+jBH1N3YZsA+MFbw, BASE64",
        "kSZ5Mx-jBH1N3YZsA-MFbw==, BASE64_URL",
        "kSZ5Mx-jBH1N3YZsA-MFbw, BASE64_URL",
        "%91%26y3%1F%A3%04%7DM%DD%86l%03%E3%05o, URL_PERCENT"
    })
    void testValidExplicitDigestInput(String text, DataEncoding encoding) {

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD5, encoding, text);

        assertEquals(DigestInputValidator.Status.VALID, result.status());

        assertEquals(Optional.of(encoding), result.encoding());

        assertArrayEquals(HexFormat.of().parseHex(REFERENCE_DIGEST), result.digestBytes());

        assertEquals(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4), result.candidates());

        assertTrue(result.decodingError().isEmpty());
    }

    @ParameterizedTest
    @CsvSource({"BASE64", "BASE64_URL"})
    void testExplicitEncodingOverridesDetection(DataEncoding encoding) {
        String text = "A".repeat(22);

        DigestInputValidator.Result automatic =
                DigestInputValidator.validateAuto(HashAlgorithm.MD5, text);

        DigestInputValidator.Result explicit =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD5, encoding, text);

        // Automatic detection prioritizes hexadecimal.
        assertEquals(DigestInputValidator.Status.INCORRECT_LENGTH, automatic.status());

        assertEquals(Optional.of(DataEncoding.HEX), automatic.encoding());

        assertEquals(11, automatic.digestBytes().length);

        // Explicit selection interprets the same input as Base64.
        assertEquals(DigestInputValidator.Status.VALID, explicit.status());

        assertEquals(Optional.of(encoding), explicit.encoding());

        assertArrayEquals(new byte[16], explicit.digestBytes());

        assertEquals(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4), explicit.candidates());
    }

    @ParameterizedTest
    @CsvSource({"-_8=, BASE64", "+/8=, BASE64_URL", "SGVsbG8=, HEX", "abc%2, URL_PERCENT"})
    void testExplicitValidationWithoutFallback(String text, DataEncoding encoding) {

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD5, encoding, text);

        assertEquals(DigestInputValidator.Status.INVALID_REPRESENTATION, result.status());

        assertEquals(Optional.of(encoding), result.encoding());

        assertEquals(0, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isPresent());
    }

    @Test
    void testExplicitUrlPercentWithoutEscapes() {
        String text = "abcdefghijklmnop";

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD5, DataEncoding.URL_PERCENT, text);

        assertEquals(DigestInputValidator.Status.VALID, result.status());

        assertEquals(Optional.of(DataEncoding.URL_PERCENT), result.encoding());

        assertArrayEquals(text.getBytes(StandardCharsets.US_ASCII), result.digestBytes());

        assertEquals(List.of(HashAlgorithm.MD5, HashAlgorithm.MD4), result.candidates());
    }

    @Test
    void testExplicitIncorrectDigestLength() {
        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD5, DataEncoding.HEX, "deadbeef");

        assertEquals(DigestInputValidator.Status.INCORRECT_LENGTH, result.status());

        assertEquals(Optional.of(DataEncoding.HEX), result.encoding());

        assertArrayEquals(HexFormat.of().parseHex("deadbeef"), result.digestBytes());

        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "\t"})
    void testExplicitEmptyInput(String text) {
        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD5, DataEncoding.HEX, text);

        assertEquals(DigestInputValidator.Status.EMPTY, result.status());

        assertEquals(Optional.of(DataEncoding.HEX), result.encoding());

        assertEquals(0, result.digestBytes().length);
        assertTrue(result.candidates().isEmpty());
        assertTrue(result.decodingError().isEmpty());
    }

    @Test
    void testExplicitWhitespaceNormalization() {
        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.MD5, DataEncoding.HEX, "  " + REFERENCE_DIGEST + "\t");

        assertEquals(DigestInputValidator.Status.VALID, result.status());

        assertArrayEquals(HexFormat.of().parseHex(REFERENCE_DIGEST), result.digestBytes());
    }

    @Test
    void testUnsupportedExplicitEncoding() {
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DigestInputValidator.validateExplicit(
                                HashAlgorithm.MD5, DataEncoding.UTF8, REFERENCE_DIGEST));
    }

    @Test
    void testNullExplicitInputs() {
        assertThrows(
                NullPointerException.class,
                () ->
                        DigestInputValidator.validateExplicit(
                                null, DataEncoding.HEX, REFERENCE_DIGEST));

        assertThrows(
                NullPointerException.class,
                () ->
                        DigestInputValidator.validateExplicit(
                                HashAlgorithm.MD5, null, REFERENCE_DIGEST));

        assertThrows(
                NullPointerException.class,
                () ->
                        DigestInputValidator.validateExplicit(
                                HashAlgorithm.MD5, DataEncoding.HEX, null));
    }

    @ParameterizedTest
    @CsvSource({
        "30, INCORRECT_LENGTH",
        "31, INVALID_REPRESENTATION",
        "32, VALID",
        "33, INVALID_REPRESENTATION",
        "34, INCORRECT_LENGTH"
    })
    void testHexadecimalDigestLengthBoundaries(
            int characterCount, DigestInputValidator.Status expectedStatus) {

        String digest = "a".repeat(characterCount);

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD5, DataEncoding.HEX, digest);

        assertEquals(expectedStatus, result.status());

        List<HashAlgorithm> expectedCandidates =
                expectedStatus == DigestInputValidator.Status.VALID
                        ? List.of(HashAlgorithm.MD5, HashAlgorithm.MD4)
                        : List.of();

        assertEquals(expectedCandidates, result.candidates());

        if (expectedStatus == DigestInputValidator.Status.INVALID_REPRESENTATION) {
            assertEquals(0, result.digestBytes().length);
            assertTrue(result.decodingError().isPresent());
        } else {
            assertEquals(characterCount / 2, result.digestBytes().length);
            assertTrue(result.decodingError().isEmpty());
        }
    }

    static Stream<Arguments> crossAlgorithmDigestValidationCases() {

        String sha1Digest = "a9993e364706816aba3e25717850c26c9cd0d89d";
        String sha256Digest = "62c28c0673f518d20281260eba331b7f7cf48de9979fdd1176ea85dee3aa0d23";

        List<HashAlgorithm> mdCandidates = List.of(MD5, MD4);
        List<HashAlgorithm> sha1Candidates = List.of(SHA1);
        List<HashAlgorithm> sha256Candidates = List.of(SHA256);
        List<HashAlgorithm> sha512Candidates = List.of(SHA512);

        return Stream.of(
                Arguments.of(MD5, mdCandidates, REFERENCE_DIGEST, VALID),
                Arguments.of(MD4, mdCandidates, REFERENCE_DIGEST, VALID),
                Arguments.of(SHA1, mdCandidates, REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA256, mdCandidates, REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA512, mdCandidates, REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(MD5, mdCandidates, MD4_REFERENCE_DIGEST, VALID),
                Arguments.of(MD4, mdCandidates, MD4_REFERENCE_DIGEST, VALID),
                Arguments.of(SHA1, mdCandidates, MD4_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA256, mdCandidates, MD4_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA512, mdCandidates, MD4_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(MD5, sha1Candidates, sha1Digest, INCORRECT_LENGTH),
                Arguments.of(MD4, sha1Candidates, sha1Digest, INCORRECT_LENGTH),
                Arguments.of(SHA1, sha1Candidates, sha1Digest, VALID),
                Arguments.of(SHA256, sha1Candidates, sha1Digest, INCORRECT_LENGTH),
                Arguments.of(SHA512, sha1Candidates, sha1Digest, INCORRECT_LENGTH),
                Arguments.of(MD5, sha256Candidates, sha256Digest, INCORRECT_LENGTH),
                Arguments.of(MD4, sha256Candidates, sha256Digest, INCORRECT_LENGTH),
                Arguments.of(SHA1, sha256Candidates, sha256Digest, INCORRECT_LENGTH),
                Arguments.of(SHA256, sha256Candidates, sha256Digest, VALID),
                Arguments.of(SHA512, sha256Candidates, sha256Digest, INCORRECT_LENGTH),
                Arguments.of(MD5, sha512Candidates, SHA512_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(MD4, sha512Candidates, SHA512_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA1, sha512Candidates, SHA512_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA256, sha512Candidates, SHA512_REFERENCE_DIGEST, INCORRECT_LENGTH),
                Arguments.of(SHA512, sha512Candidates, SHA512_REFERENCE_DIGEST, VALID));
    }

    @ParameterizedTest
    @MethodSource("crossAlgorithmDigestValidationCases")
    void testCrossAlgorithmDigestValidation(
            HashAlgorithm selectedAlgorithm,
            List<HashAlgorithm> expectedCandidates,
            String digest,
            DigestInputValidator.Status expectedStatus) {

        DigestInputValidator.Result result =
                DigestInputValidator.validateAuto(selectedAlgorithm, digest);

        assertEquals(expectedStatus, result.status());
        assertEquals(Optional.of(DataEncoding.HEX), result.encoding());
        assertArrayEquals(HexFormat.of().parseHex(digest), result.digestBytes());
        assertEquals(expectedCandidates, result.candidates());
        assertTrue(result.decodingError().isEmpty());
    }

    @ParameterizedTest
    @CsvSource({
        "38, INCORRECT_LENGTH",
        "39, INVALID_REPRESENTATION",
        "40, VALID",
        "41, INVALID_REPRESENTATION",
        "42, INCORRECT_LENGTH"
    })
    void testSha1HexadecimalDigestLengthBoundaries(
            int characterCount, DigestInputValidator.Status expectedStatus) {

        String digest = "a".repeat(characterCount);

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.SHA1, DataEncoding.HEX, digest);

        assertEquals(expectedStatus, result.status());

        List<HashAlgorithm> expectedCandidates =
                expectedStatus == DigestInputValidator.Status.VALID
                        ? List.of(HashAlgorithm.SHA1)
                        : List.of();

        assertEquals(expectedCandidates, result.candidates());

        if (expectedStatus == DigestInputValidator.Status.INVALID_REPRESENTATION) {

            assertEquals(0, result.digestBytes().length);
            assertTrue(result.decodingError().isPresent());

        } else {
            assertEquals(characterCount / 2, result.digestBytes().length);

            assertTrue(result.decodingError().isEmpty());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "62, INCORRECT_LENGTH",
        "63, INVALID_REPRESENTATION",
        "64, VALID",
        "65, INVALID_REPRESENTATION",
        "66, INCORRECT_LENGTH"
    })
    void testSha256HexadecimalDigestLengthBoundaries(
            int characterCount, DigestInputValidator.Status expectedStatus) {

        String digest = "a".repeat(characterCount);

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA256, DataEncoding.HEX, digest);

        assertEquals(expectedStatus, result.status());

        List<HashAlgorithm> expectedCandidates =
                expectedStatus == DigestInputValidator.Status.VALID
                        ? List.of(HashAlgorithm.SHA256)
                        : List.of();

        assertEquals(expectedCandidates, result.candidates());

        if (expectedStatus == DigestInputValidator.Status.INVALID_REPRESENTATION) {

            assertEquals(0, result.digestBytes().length);
            assertTrue(result.decodingError().isPresent());

        } else {
            assertEquals(characterCount / 2, result.digestBytes().length);

            assertTrue(result.decodingError().isEmpty());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "126, INCORRECT_LENGTH",
        "127, INVALID_REPRESENTATION",
        "128, VALID",
        "129, INVALID_REPRESENTATION",
        "130, INCORRECT_LENGTH"
    })
    void testSha512HexadecimalDigestLengthBoundaries(
            int characterCount, DigestInputValidator.Status expectedStatus) {

        String digest = "a".repeat(characterCount);

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(
                        HashAlgorithm.SHA512, DataEncoding.HEX, digest);

        assertEquals(expectedStatus, result.status());

        List<HashAlgorithm> expectedCandidates =
                expectedStatus == DigestInputValidator.Status.VALID
                        ? List.of(HashAlgorithm.SHA512)
                        : List.of();

        assertEquals(expectedCandidates, result.candidates());

        if (expectedStatus == DigestInputValidator.Status.INVALID_REPRESENTATION) {
            assertEquals(0, result.digestBytes().length);
            assertTrue(result.decodingError().isPresent());
        } else {
            assertEquals(characterCount / 2, result.digestBytes().length);
            assertTrue(result.decodingError().isEmpty());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "30, INCORRECT_LENGTH",
        "31, INVALID_REPRESENTATION",
        "32, VALID",
        "33, INVALID_REPRESENTATION",
        "34, INCORRECT_LENGTH"
    })
    void testMd4HexadecimalDigestLengthBoundaries(
            int characterCount, DigestInputValidator.Status expectedStatus) {

        String digest = "a".repeat(characterCount);

        DigestInputValidator.Result result =
                DigestInputValidator.validateExplicit(HashAlgorithm.MD4, DataEncoding.HEX, digest);

        assertEquals(expectedStatus, result.status());

        List<HashAlgorithm> expectedCandidates =
                expectedStatus == DigestInputValidator.Status.VALID
                        ? List.of(HashAlgorithm.MD5, HashAlgorithm.MD4)
                        : List.of();

        assertEquals(expectedCandidates, result.candidates());

        if (expectedStatus == DigestInputValidator.Status.INVALID_REPRESENTATION) {
            assertEquals(0, result.digestBytes().length);
            assertTrue(result.decodingError().isPresent());
        } else {
            assertEquals(characterCount / 2, result.digestBytes().length);
            assertTrue(result.decodingError().isEmpty());
        }
    }
}
