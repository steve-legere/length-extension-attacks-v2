package crypto;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.nio.ByteBuffer;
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

class Md5LengthExtensionTest {

    @ParameterizedTest
    @CsvSource({
        "0,  0, 64, 0000000000000000",
        "16, 3, 45, 9800000000000000",
        "16, 39, 9, b801000000000000",
        "16, 40, 72, c001000000000000",
        "8, 56, 64, 0002000000000000"
    })
    void testGluePadding(
            long secretLength,
            int originalMessageLength,
            int expectedPaddingLength,
            String expectedBitLength) {

        byte[] padding = Md5LengthExtension.gluePadding(secretLength, originalMessageLength);

        // Validate padding length
        assertEquals(expectedPaddingLength, padding.length);

        // Validate block alignment
        assertEquals(0, (secretLength + originalMessageLength + padding.length) % 64);

        // Validate padding marker
        assertEquals((byte) 0x80, padding[0]);

        // Validate encoded bit length
        byte[] encodedBitLength =
                Arrays.copyOfRange(padding, padding.length - Long.BYTES, padding.length);

        assertEquals(expectedBitLength, HexFormat.of().formatHex(encodedBitLength));
    }

    @Test
    void testNegativeLengths() {
        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.gluePadding(-1, 10));

        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.gluePadding(16, -1));
    }

    @Test
    void testLengthOverflow() {
        assertThrows(
                ArithmeticException.class, () -> Md5LengthExtension.gluePadding(Long.MAX_VALUE, 1));
    }

    @Test
    void testExtendedMessageConstruction() {
        byte[] originalMessage = bytes(0x01, 0x02, 0x03);
        byte[] gluePadding = bytes(0x80, 0x00);
        byte[] appendData = bytes(0x04, 0x05);

        byte[] expected = bytes(0x01, 0x02, 0x03, 0x80, 0x00, 0x04, 0x05);

        byte[] actual =
                Md5LengthExtension.buildExtendedMessage(originalMessage, gluePadding, appendData);

        assertArrayEquals(expected, actual);
    }

    @Test
    void testEmptyMessageComponents() {
        byte[] empty = new byte[0];
        byte[] data = bytes(0x01, 0x02);

        assertArrayEquals(empty, Md5LengthExtension.buildExtendedMessage(empty, empty, empty));

        assertArrayEquals(data, Md5LengthExtension.buildExtendedMessage(data, empty, empty));

        assertArrayEquals(data, Md5LengthExtension.buildExtendedMessage(empty, data, empty));

        assertArrayEquals(data, Md5LengthExtension.buildExtendedMessage(empty, empty, data));
    }

    @Test
    void testBinaryDataPreservation() {
        byte[] originalMessage = bytes(0x00, 0xff);
        byte[] gluePadding = bytes(0x80, 0x00);
        byte[] appendData = bytes(0xfe, 0xab);

        byte[] actual =
                Md5LengthExtension.buildExtendedMessage(originalMessage, gluePadding, appendData);

        assertEquals("00ff8000feab", HexFormat.of().formatHex(actual));
    }

    @Test
    void testExtendedMessageIndependence() {
        byte[] originalMessage = {1, 2};
        byte[] gluePadding = {3, 4};
        byte[] appendData = {5, 6};

        byte[] result =
                Md5LengthExtension.buildExtendedMessage(originalMessage, gluePadding, appendData);

        assertArrayEquals(new byte[] {1, 2}, originalMessage);
        assertArrayEquals(new byte[] {3, 4}, gluePadding);
        assertArrayEquals(new byte[] {5, 6}, appendData);

        // Modifying the result must not affect the input arrays.
        result[0] = 99;
        result[2] = 99;
        result[4] = 99;

        assertArrayEquals(new byte[] {1, 2}, originalMessage);
        assertArrayEquals(new byte[] {3, 4}, gluePadding);
        assertArrayEquals(new byte[] {5, 6}, appendData);

        // Modifying the input arrays must not affect the result.
        originalMessage[1] = 88;
        gluePadding[1] = 88;
        appendData[1] = 88;

        assertArrayEquals(new byte[] {99, 2, 99, 4, 99, 6}, result);
    }

    @Test
    void testNullMessageComponents() {
        byte[] empty = new byte[0];

        assertThrows(
                NullPointerException.class,
                () -> Md5LengthExtension.buildExtendedMessage(null, empty, empty));

        assertThrows(
                NullPointerException.class,
                () -> Md5LengthExtension.buildExtendedMessage(empty, null, empty));

        assertThrows(
                NullPointerException.class,
                () -> Md5LengthExtension.buildExtendedMessage(empty, empty, null));
    }

    @ParameterizedTest
    @CsvSource({"3,   0", "3,   1", "3,  55", "3,  56", "3,  64", "56, 65", "120, 129", "0, 128"})
    void testHashContinuation(int originalLength, int appendLength)
            throws NoSuchAlgorithmException {

        byte[] original = new byte[originalLength];
        byte[] appendData = new byte[appendLength];

        new Random(42).nextBytes(original);
        new Random(43).nextBytes(appendData);

        MessageDigest md5 = MessageDigest.getInstance("MD5");

        // Calculate the original digest and reconstruct its state.
        byte[] originalDigest = md5.digest(original);

        Md5State originalState = Md5State.fromDigestBytes(originalDigest);

        // Determine the number of bytes previously processed.
        byte[] gluePadding = Md5Padding.generate(original.length);

        long processedLength = (long) original.length + gluePadding.length;

        // Calculate the reference digest using Java's MD5 implementation.
        md5.update(original);
        md5.update(gluePadding);

        byte[] expected = md5.digest(appendData);

        // Calculate the digest using our continuation implementation.
        Md5State actual =
                Md5LengthExtension.continueHash(originalState, processedLength, appendData);

        assertArrayEquals(expected, actual.toDigestBytes());
    }

    @Test
    void testContinuationFromInitialState() throws NoSuchAlgorithmException {

        byte[] data = bytes(0x00, 0x80, 0xff, 0xab);

        byte[] expected = MessageDigest.getInstance("MD5").digest(data);

        Md5State actual = Md5LengthExtension.continueHash(Md5State.initial(), 0, data);

        assertArrayEquals(expected, actual.toDigestBytes());
    }

    @Test
    void testInvalidProcessedLengths() {
        Md5State state = Md5State.initial();
        byte[] data = bytes(0x01);

        assertThrows(
                IllegalArgumentException.class,
                () -> Md5LengthExtension.continueHash(state, -64, data));

        assertThrows(
                IllegalArgumentException.class,
                () -> Md5LengthExtension.continueHash(state, 63, data));

        assertThrows(
                IllegalArgumentException.class,
                () -> Md5LengthExtension.continueHash(state, 65, data));
    }

    @Test
    void testNullContinuationInputs() {
        assertThrows(
                NullPointerException.class,
                () -> Md5LengthExtension.continueHash(null, 64, bytes()));

        assertThrows(
                NullPointerException.class,
                () -> Md5LengthExtension.continueHash(Md5State.initial(), 64, null));
    }

    @Test
    void testContinuationLengthOverflow() {
        long largestAlignedLength = Long.MAX_VALUE - (Long.MAX_VALUE % 64);

        assertThrows(
                ArithmeticException.class,
                () ->
                        Md5LengthExtension.continueHash(
                                Md5State.initial(), largestAlignedLength, new byte[64]));
    }

    @Test
    void testCompleteLengthExtension() throws NoSuchAlgorithmException {

        byte[] secret = bytes(0x10, 0x20, 0x30, 0x40);
        byte[] originalMessage = bytes(0x61, 0x62, 0x63);
        byte[] appendData = bytes(0x00, 0xff, 0x42);

        MessageDigest md5 = MessageDigest.getInstance("MD5");

        // Calculate the original reference digest.
        md5.update(secret);

        byte[] originalDigest = md5.digest(originalMessage);

        // Construct the expected extended message independently.
        byte[] expectedMessage =
                HexFormat.of()
                        .parseHex("61626380" + "00".repeat(48) + "3800000000000000" + "00ff42");

        // Calculate the reference digest of the extended message.
        md5.update(secret);

        byte[] expectedDigest = md5.digest(expectedMessage);

        // Execute the complete operation through the public interface.
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage, originalDigest, secret.length, appendData);

        LengthExtensionResult result = Md5LengthExtension.extend(request);

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testNullRequest() {
        assertThrows(NullPointerException.class, () -> Md5LengthExtension.extend(null));
    }

    @Test
    void testInvalidOriginalDigest() {
        LengthExtensionRequest tooShort =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[15], 16, bytes());

        LengthExtensionRequest tooLong =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[17], 16, bytes());

        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.extend(tooShort));

        assertThrows(IllegalArgumentException.class, () -> Md5LengthExtension.extend(tooLong));
    }

    @Test
    void testOriginalLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(0x01),
                        HexFormat.of().parseHex("900150983cd24fb0d6963f7d28e17f72"),
                        Long.MAX_VALUE,
                        bytes());

        assertThrows(ArithmeticException.class, () -> Md5LengthExtension.extend(request));
    }

    @Test
    void testProcessedLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(),
                        HexFormat.of().parseHex("900150983cd24fb0d6963f7d28e17f72"),
                        Long.MAX_VALUE,
                        bytes());

        assertThrows(ArithmeticException.class, () -> Md5LengthExtension.extend(request));
    }

    @ParameterizedTest
    @CsvSource({
        "0,   0,    0, 64, 0000000000000000",
        "0,   3,    1, 61, 1800000000000000",
        "16, 39,   55,  9, b801000000000000",
        "16, 40,   56, 72, c001000000000000",
        "1,  62,   63, 65, f801000000000000",
        "32, 32,   64, 64, 0002000000000000",
        "16, 49,   65, 63, 0802000000000000",
        "32, 87,  119,  9, b803000000000000",
        "32, 88,  120, 72, c003000000000000",
        "64, 64,  129, 64, 0004000000000000",
        "128, 257, 1024, 63, 080c000000000000"
    })
    void testEndToEndLengthExtension(
            int secretLength,
            int originalLength,
            int appendLength,
            int expectedPaddingLength,
            String expectedBitLength)
            throws NoSuchAlgorithmException {

        // Generate reproducible binary input data.
        byte[] secret = new byte[secretLength];
        byte[] originalMessage = new byte[originalLength];
        byte[] appendData = new byte[appendLength];

        new Random(42).nextBytes(secret);
        new Random(43).nextBytes(originalMessage);
        new Random(44).nextBytes(appendData);

        MessageDigest md5 = MessageDigest.getInstance("MD5");

        // Calculate the original reference digest.
        md5.update(secret);

        byte[] originalDigest = md5.digest(originalMessage);

        // Construct the expected padding independently of our engine.
        byte[] expectedPadding =
                HexFormat.of()
                        .parseHex(
                                "80" + "00".repeat(expectedPaddingLength - 9) + expectedBitLength);

        // Construct the expected extended message.
        byte[] expectedMessage =
                ByteBuffer.allocate(originalLength + expectedPaddingLength + appendLength)
                        .put(originalMessage)
                        .put(expectedPadding)
                        .put(appendData)
                        .array();

        // Calculate the expected digest using Java's MD5 implementation.
        md5.update(secret);

        byte[] expectedDigest = md5.digest(expectedMessage);

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        originalMessage, originalDigest, secretLength, appendData);

        LengthExtensionResult result = Md5LengthExtension.extend(request);

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testIncorrectSecretLength() throws NoSuchAlgorithmException {

        byte[] secret = bytes(0xde, 0xad, 0xbe, 0xef);
        byte[] originalMessage = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] appendData = bytes(0xfe, 0x00, 0x42);

        byte[] originalDigest = HexFormat.of().parseHex("912679331fa3047d4ddd866c03e3056f");

        LengthExtensionResult correctResult =
                Md5LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(
                                originalMessage, originalDigest, 4, appendData));

        LengthExtensionResult incorrectResult =
                Md5LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(
                                originalMessage, originalDigest, 5, appendData));

        // Both assumptions produce the same processed block count.
        assertArrayEquals(
                correctResult.extendedDigestBytes(), incorrectResult.extendedDigestBytes());

        // The reconstructed messages differ in length.
        assertNotEquals(
                correctResult.extendedMessage().length, incorrectResult.extendedMessage().length);

        // Independently validate the incorrect result using the actual secret.
        MessageDigest md5 = MessageDigest.getInstance("MD5");

        md5.update(secret);

        byte[] actualDigest = md5.digest(incorrectResult.extendedMessage());

        assertFalse(Arrays.equals(incorrectResult.extendedDigestBytes(), actualDigest));
    }

    @Test
    void testBinaryDigestInterface() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(0x00, 0xff, 0x80, 0x61, 0x62),
                        HexFormat.of().parseHex("912679331fa3047d4ddd866c03e3056f"),
                        4,
                        bytes(0xfe, 0x00, 0x42));

        LengthExtensionResult result = Md5LengthExtension.extend(request);

        byte[] expectedDigest = HexFormat.of().parseHex("50e5297800ba819586a8998b88fc344c");

        // Validate the new binary interface.
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }
}
