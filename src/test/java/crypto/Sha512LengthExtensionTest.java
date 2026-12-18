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

class Sha512LengthExtensionTest {

    @ParameterizedTest
    @CsvSource({
        "0, 0, 0, 128, 00000000000000000000000000000000",
        "0, 3, 1, 125, 00000000000000000000000000000018",
        "16, 95, 111, 17, 00000000000000000000000000000378",
        "16, 96, 112, 144, 00000000000000000000000000000380",
        "1, 126, 127, 129, 000000000000000000000000000003f8",
        "32, 96, 128, 128, 00000000000000000000000000000400",
        "16, 113, 129, 127, 00000000000000000000000000000408",
        "32, 207, 239, 17, 00000000000000000000000000000778",
        "32, 208, 240, 144, 00000000000000000000000000000780",
        "128, 128, 257, 128, 00000000000000000000000000000800",
        "128, 257, 1024, 127, 00000000000000000000000000000c08",
        "1, 0, 0, 127, 00000000000000000000000000000008",
        "0, 129, 0, 127, 00000000000000000000000000000408"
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
                                "80" + "00".repeat(expectedPaddingLength - 17) + expectedBitLength);
        byte[] expectedMessage = new byte[originalLength + expectedPaddingLength + appendLength];
        System.arraycopy(original, 0, expectedMessage, 0, originalLength);
        System.arraycopy(
                expectedPadding, 0, expectedMessage, originalLength, expectedPaddingLength);
        System.arraycopy(
                append, 0, expectedMessage, originalLength + expectedPaddingLength, appendLength);

        // JCA supplies an independent digest implementation.
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        sha512.update(secret);
        byte[] originalDigest = sha512.digest(original);
        sha512.update(secret);
        byte[] expectedDigest = sha512.digest(expectedMessage);

        LengthExtensionResult result =
                Sha512LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(
                                original, originalDigest, secretLength, append));

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 110, 111, 112, 127, 128, 129, 239, 240, 255, 256, 257, 1024})
    void testContinuationFromInitialState(int length) throws NoSuchAlgorithmException {
        byte[] data = new byte[length];
        new Random(45).nextBytes(data);
        byte[] originalData = data.clone();

        Sha512State actual = Sha512LengthExtension.continueHash(Sha512State.initial(), 0, data);

        assertArrayEquals(
                MessageDigest.getInstance("SHA-512").digest(data), actual.toDigestBytes());
        assertArrayEquals(originalData, data);
    }

    @Test
    void testContinuationFromExistingState() throws NoSuchAlgorithmException {
        byte[] original = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] append = bytes(0xfe, 0x00, 0x42);
        byte[] glue =
                HexFormat.of()
                        .parseHex("80" + "00".repeat(106) + "00000000000000000000000000000028");

        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        Sha512State state = Sha512State.fromDigestBytes(sha512.digest(original));
        sha512.update(original);
        sha512.update(glue);
        byte[] expected = sha512.digest(append);

        assertArrayEquals(
                expected, Sha512LengthExtension.continueHash(state, 128, append).toDigestBytes());
    }

    @Test
    void testExtendedMessageConstruction() {
        byte[] original = bytes(0x00, 0xff);
        byte[] glue = bytes(0x80, 0x00);
        byte[] append = bytes(0xfe, 0x42);

        byte[] result = Sha512LengthExtension.buildExtendedMessage(original, glue, append);

        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
        original[0] = 1;
        glue[0] = 1;
        append[0] = 1;
        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
    }

    @Test
    void testEmptyMessageComponents() {
        assertArrayEquals(
                new byte[0], Sha512LengthExtension.buildExtendedMessage(bytes(), bytes(), bytes()));
    }

    @Test
    void testNullMessageComponents() {
        assertThrows(
                NullPointerException.class,
                () -> Sha512LengthExtension.buildExtendedMessage(null, bytes(), bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha512LengthExtension.buildExtendedMessage(bytes(), null, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha512LengthExtension.buildExtendedMessage(bytes(), bytes(), null));
    }

    @Test
    void testIncorrectSecretLength() throws NoSuchAlgorithmException {
        byte[] secret = bytes(0xde, 0xad, 0xbe, 0xef);
        byte[] original = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] append = bytes(0xfe, 0x00, 0x42);
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        sha512.update(secret);
        byte[] digest = sha512.digest(original);

        LengthExtensionResult correct =
                Sha512LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 4, append));
        LengthExtensionResult incorrect =
                Sha512LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 5, append));

        // Both assumptions reconstruct the same processed block count, but different glue.
        assertArrayEquals(correct.extendedDigestBytes(), incorrect.extendedDigestBytes());
        assertNotEquals(correct.extendedMessage().length, incorrect.extendedMessage().length);

        sha512.update(secret);
        assertArrayEquals(correct.extendedDigestBytes(), sha512.digest(correct.extendedMessage()));
        sha512.update(secret);
        assertFalse(
                Arrays.equals(
                        incorrect.extendedDigestBytes(),
                        sha512.digest(incorrect.extendedMessage())));
    }

    @ParameterizedTest
    @ValueSource(longs = {-128, -1, 1, 127, 129})
    void testInvalidProcessedLength(long length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha512LengthExtension.continueHash(Sha512State.initial(), length, bytes()));
    }

    @Test
    void testNullContinuationInputs() {
        assertThrows(
                NullPointerException.class,
                () -> Sha512LengthExtension.continueHash(null, 128, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Sha512LengthExtension.continueHash(Sha512State.initial(), 128, null));
    }

    @Test
    void testContinuationLengthOverflow() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 128);
        assertThrows(
                ArithmeticException.class,
                () ->
                        Sha512LengthExtension.continueHash(
                                Sha512State.initial(), largestAligned, new byte[128]));
    }

    @Test
    void testContinuationAtMaximumLongLength() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 128);
        byte[] append = new byte[127];

        // Independently construct the two final blocks for Long.MAX_VALUE bytes.
        byte[] finalBlocks = new byte[256];
        finalBlocks[127] = (byte) 0x80;
        byte[] bitLength = HexFormat.of().parseHex("0000000000000003fffffffffffffff8");
        System.arraycopy(bitLength, 0, finalBlocks, 240, bitLength.length);

        Sha512State initial = Sha512State.initial();
        Sha512State expected =
                Sha512Compression.compress(initial, Arrays.copyOfRange(finalBlocks, 0, 128));
        expected = Sha512Compression.compress(expected, Arrays.copyOfRange(finalBlocks, 128, 256));

        assertEquals(expected, Sha512LengthExtension.continueHash(initial, largestAligned, append));
    }

    @Test
    void testNullRequest() {
        assertThrows(NullPointerException.class, () -> Sha512LengthExtension.extend(null));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 20, 32, 63, 65, 128})
    void testInvalidOriginalDigest(int length) {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[length], 0, bytes());
        assertThrows(IllegalArgumentException.class, () -> Sha512LengthExtension.extend(request));
    }

    @Test
    void testOriginalLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(1), new byte[64], Long.MAX_VALUE, bytes());
        assertThrows(ArithmeticException.class, () -> Sha512LengthExtension.extend(request));
    }

    @Test
    void testProcessedLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(), new byte[64], Long.MAX_VALUE, bytes());
        assertThrows(ArithmeticException.class, () -> Sha512LengthExtension.extend(request));
    }

    @Test
    void testExtendedLengthOverflow() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 128);
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(), new byte[64], largestAligned - 17, new byte[128]);
        assertThrows(ArithmeticException.class, () -> Sha512LengthExtension.extend(request));
    }
}
