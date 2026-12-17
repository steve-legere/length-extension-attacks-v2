package crypto;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Sha256LengthExtensionTest {

    @ParameterizedTest
    @CsvSource({
        "0, 0, 0, 64, 0000000000000000",
        "0, 3, 1, 61, 0000000000000018",
        "16, 39, 55, 9, 00000000000001b8",
        "16, 40, 56, 72, 00000000000001c0",
        "1, 62, 63, 65, 00000000000001f8",
        "32, 32, 64, 64, 0000000000000200",
        "16, 49, 65, 63, 0000000000000208",
        "32, 87, 119, 9, 00000000000003b8",
        "32, 88, 120, 72, 00000000000003c0",
        "64, 64, 129, 64, 0000000000000400",
        "128, 257, 1024, 63, 0000000000000c08"
    })
    void testEndToEndLengthExtension(
            int secretLength,
            int originalLength,
            int appendLength,
            int expectedPaddingLength,
            String expectedBitLength)
            throws NoSuchAlgorithmException {
        byte[] secret = new byte[secretLength];
        byte[] original = new byte[originalLength];
        byte[] append = new byte[appendLength];
        new Random(42).nextBytes(secret);
        new Random(43).nextBytes(original);
        new Random(44).nextBytes(append);

        // Build expected glue independently of the production padding implementation.
        byte[] expectedPadding =
                HexFormat.of()
                        .parseHex(
                                "80" + "00".repeat(expectedPaddingLength - 9) + expectedBitLength);
        byte[] expectedMessage = new byte[originalLength + expectedPaddingLength + appendLength];
        System.arraycopy(original, 0, expectedMessage, 0, originalLength);
        System.arraycopy(
                expectedPadding, 0, expectedMessage, originalLength, expectedPaddingLength);
        System.arraycopy(
                append, 0, expectedMessage, originalLength + expectedPaddingLength, appendLength);

        // JCA supplies an independent digest implementation.
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(secret);
        byte[] originalDigest = sha256.digest(original);
        sha256.update(secret);
        byte[] expectedDigest = sha256.digest(expectedMessage);

        LengthExtensionResult result =
                Sha256LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(
                                original, originalDigest, secretLength, append));

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 55, 56, 63, 64, 65, 119, 120, 129, 1024})
    void testContinuationFromInitialState(int length) throws NoSuchAlgorithmException {
        byte[] data = new byte[length];
        new Random(45).nextBytes(data);
        byte[] originalData = data.clone();

        Sha256State actual = Sha256LengthExtension.continueHash(Sha256State.initial(), 0, data);

        assertArrayEquals(
                MessageDigest.getInstance("SHA-256").digest(data), actual.toDigestBytes());
        assertArrayEquals(originalData, data);
    }

    @Test
    void testContinuationFromExistingState() throws NoSuchAlgorithmException {
        byte[] original = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] append = bytes(0xfe, 0x00, 0x42);
        byte[] glue = HexFormat.of().parseHex("80" + "00".repeat(50) + "0000000000000028");

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        Sha256State state = Sha256State.fromDigestBytes(sha256.digest(original));
        sha256.update(original);
        sha256.update(glue);
        byte[] expected = sha256.digest(append);

        assertArrayEquals(
                expected, Sha256LengthExtension.continueHash(state, 64, append).toDigestBytes());
    }

    @Test
    void testExtendedMessageConstruction() {
        byte[] original = bytes(0x00, 0xff);
        byte[] glue = bytes(0x80, 0x00);
        byte[] append = bytes(0xfe, 0x42);

        byte[] result = Sha256LengthExtension.buildExtendedMessage(original, glue, append);

        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
        original[0] = 1;
        glue[0] = 1;
        append[0] = 1;
        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
    }

    @Test
    void testEmptyMessageComponents() {
        assertArrayEquals(
                new byte[0], Sha256LengthExtension.buildExtendedMessage(bytes(), bytes(), bytes()));
    }

    @Test
    void testNullMessageComponents() {
        assertThrows(
                NullPointerException.class,
                () -> Sha256LengthExtension.buildExtendedMessage(null, bytes(), bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha256LengthExtension.buildExtendedMessage(bytes(), null, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha256LengthExtension.buildExtendedMessage(bytes(), bytes(), null));
    }

    @Test
    void testIncorrectSecretLength() throws NoSuchAlgorithmException {
        byte[] secret = bytes(0xde, 0xad, 0xbe, 0xef);
        byte[] original = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] append = bytes(0xfe, 0x00, 0x42);
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update(secret);
        byte[] digest = sha256.digest(original);

        LengthExtensionResult correct =
                Sha256LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 4, append));
        LengthExtensionResult incorrect =
                Sha256LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 5, append));

        // Both assumptions reconstruct the same processed block count, but different glue.
        assertArrayEquals(correct.extendedDigestBytes(), incorrect.extendedDigestBytes());
        assertNotEquals(correct.extendedMessage().length, incorrect.extendedMessage().length);

        sha256.update(secret);
        assertArrayEquals(correct.extendedDigestBytes(), sha256.digest(correct.extendedMessage()));
        sha256.update(secret);
        assertFalse(
                Arrays.equals(
                        incorrect.extendedDigestBytes(),
                        sha256.digest(incorrect.extendedMessage())));
    }

    @ParameterizedTest
    @ValueSource(longs = {-64, -1, 1, 63, 65})
    void testInvalidProcessedLength(long length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha256LengthExtension.continueHash(Sha256State.initial(), length, bytes()));
    }

    @Test
    void testNullContinuationInputs() {
        assertThrows(
                NullPointerException.class,
                () -> Sha256LengthExtension.continueHash(null, 64, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha256LengthExtension.continueHash(Sha256State.initial(), 64, null));
    }

    @Test
    void testContinuationLengthOverflow() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 64);
        assertThrows(
                ArithmeticException.class,
                () ->
                        Sha256LengthExtension.continueHash(
                                Sha256State.initial(), largestAligned, new byte[64]));
    }

    @Test
    void testContinuationAtSha256LengthLimit() {
        long largestValidAligned = (1L << 61) - 64;
        // A synthetic chaining state allows boundary testing without huge allocations.
        assertEquals(
                32,
                Sha256LengthExtension.continueHash(
                                Sha256State.initial(), largestValidAligned, new byte[63])
                        .toDigestBytes()
                        .length);
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        Sha256LengthExtension.continueHash(
                                Sha256State.initial(), largestValidAligned, new byte[64]));
    }

    @Test
    void testNullRequest() {
        assertThrows(NullPointerException.class, () -> Sha256LengthExtension.extend(null));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 20, 31, 33, 64})
    void testInvalidOriginalDigest(int length) {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[length], 0, bytes());
        assertThrows(IllegalArgumentException.class, () -> Sha256LengthExtension.extend(request));
    }

    @Test
    void testOriginalLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(1), new byte[32], Long.MAX_VALUE, bytes());
        assertThrows(ArithmeticException.class, () -> Sha256LengthExtension.extend(request));
    }

    @Test
    void testOriginalMessageExceedsSha256Limit() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[32], 1L << 61, bytes());
        assertThrows(IllegalArgumentException.class, () -> Sha256LengthExtension.extend(request));
    }

    @Test
    void testGluePaddingPushesExtendedMessageBeyondSha256Limit() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(), new byte[32], (1L << 61) - 1, bytes());
        assertThrows(IllegalArgumentException.class, () -> Sha256LengthExtension.extend(request));
    }
}
