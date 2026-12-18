package crypto;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.Arrays;
import java.util.HexFormat;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Md4LengthExtensionTest {

    // Original and extended digests from OpenSSL MD4; glue lengths and length fields
    // calculated independently of the production padding implementation. The reference secret
    // uses pattern(secretLength, 0x11) and is never supplied to the length extension engine.
    @ParameterizedTest
    @CsvSource({
        "0, 0, 0, 64, 0000000000000000, 31d6cfe0d16ae931b73c59d7e0c089c0, bbd35e5215a4f49086ac51702ac8f453",
        "0, 3, 1, 61, 1800000000000000, 66803ee790c7014fa3d942e868dc07e1, e59be78c8eca99c70a261d170befd692",
        "16, 39, 55, 9, b801000000000000, 553992ed0ed600e441936725722b5266, 73e920b385ead33d97ea6fb88eaab839",
        "16, 40, 56, 72, c001000000000000, 0aa1278671cb34cb372d0e3a0f38ee9b, 468c3d3c1bbfca0d70f0e5a107b25ac7",
        "1, 62, 63, 65, f801000000000000, 9ca628e98dfb11468f9ad92b314de455, ea5fefa3670c752cadac15b792a05160",
        "32, 32, 64, 64, 0002000000000000, 7f30c937a9c2f6d7bbe42394a19f94e9, b92c50331bc5bbc02fbf5f733075415e",
        "16, 49, 65, 63, 0802000000000000, a0bc60b86860e078cc1e3be9b91ee6a7, 35eaa6058154b7ea73a6e29e064b82b8",
        "32, 87, 119, 9, b803000000000000, 0bed51ac53b69546d2aee2cb48c5d97c, 40e6885f387a6b6d0249590bae900e12",
        "32, 88, 120, 72, c003000000000000, 92e4a7daf7da215a818a64fd3d91da05, 35595db08e34408bb07e424a7c67fff2",
        "64, 64, 129, 64, 0004000000000000, 44013eab2654496a9818986bcffbb01a, 1601456d5f9d6236672d409c5090e6f4",
        "128, 257, 1024, 63, 080c000000000000, f11a5b44e7f4be99d60a5a64935b5c74, 9b61a8e60bb24012986bb029e6fcc6d7",
        "1, 0, 0, 63, 0800000000000000, 021040415a5881fd1776f38cdb61cdba, aa635caf337678187fb9402876ce824c",
        "0, 65, 0, 63, 0802000000000000, 754e9130499954799825cf0e41039d72, bf8011144ce1ae71228f943929a48630"
    })
    void testEndToEndLengthExtension(
            int secretLength,
            int originalLength,
            int appendLength,
            int expectedPaddingLength,
            String expectedBitLength,
            String originalDigest,
            String extendedDigest) {
        byte[] original = pattern(originalLength, 0x80);
        byte[] append = pattern(appendLength, 0xff);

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

        LengthExtensionResult result =
                Md4LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(
                                original,
                                HexFormat.of().parseHex(originalDigest),
                                secretLength,
                                append));

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(HexFormat.of().parseHex(extendedDigest), result.extendedDigestBytes());
    }

    // Fully independent fixtures for continuation from the standard initialization vector.
    @ParameterizedTest
    @CsvSource({
        "0, 31d6cfe0d16ae931b73c59d7e0c089c0",
        "1, b5d77315d106a40ea4af0d08ab95fb9c",
        "55, b0f64221d1a8f5da6cbf038890936f63",
        "56, 99451cdd95e8b1f8dd66176f6d25d420",
        "63, 1add9900115bd8b56334c02f112babda",
        "64, c088c3517b002d78487165457afb921f",
        "65, 1238fe971e7d6741571ddde8235c2859",
        "119, bba64e6cf3dcd0b7207b3bf0c6494267",
        "120, 05e6bb2cca7b544d93016d077f20b317",
        "129, 9192649718b73cf45d780889c2f4ecc8",
        "1024, 7a49d46923e3c3d3ef3244998f8460f2"
    })
    void testContinuationFromInitialState(int length, String expectedDigest) {
        byte[] data = pattern(length, 0x45);
        byte[] originalData = data.clone();

        Md4State actual = Md4LengthExtension.continueHash(Md4State.initial(), 0, data);

        assertArrayEquals(HexFormat.of().parseHex(expectedDigest), actual.toDigestBytes());
        assertArrayEquals(originalData, data);
    }

    @Test
    void testContinuationFromExistingState() {
        byte[] append = bytes(0xfe, 0x00, 0x42);

        // MD4(00ff806162) and MD4(00ff806162 || glue || fe0042), from OpenSSL.
        Md4State state =
                Md4State.fromDigestBytes(
                        HexFormat.of().parseHex("ea8f0f4c9e3c53c2b356d96ef2a83960"));
        byte[] expected = HexFormat.of().parseHex("dfd462677eba43a690a1973a75592173");

        assertArrayEquals(
                expected, Md4LengthExtension.continueHash(state, 64, append).toDigestBytes());
    }

    @Test
    void testExtendedMessageConstruction() {
        byte[] original = bytes(0x00, 0xff);
        byte[] glue = bytes(0x80, 0x00);
        byte[] append = bytes(0xfe, 0x42);

        byte[] result = Md4LengthExtension.buildExtendedMessage(original, glue, append);

        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
        original[0] = 1;
        glue[0] = 1;
        append[0] = 1;
        assertArrayEquals(bytes(0x00, 0xff, 0x80, 0x00, 0xfe, 0x42), result);
    }

    @Test
    void testEmptyMessageComponents() {
        assertArrayEquals(
                new byte[0], Md4LengthExtension.buildExtendedMessage(bytes(), bytes(), bytes()));
    }

    @Test
    void testNullMessageComponents() {
        assertThrows(
                NullPointerException.class,
                () -> Md4LengthExtension.buildExtendedMessage(null, bytes(), bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Md4LengthExtension.buildExtendedMessage(bytes(), null, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Md4LengthExtension.buildExtendedMessage(bytes(), bytes(), null));
    }

    @Test
    void testIncorrectSecretLength() {
        byte[] original = bytes(0x00, 0xff, 0x80, 0x61, 0x62);
        byte[] append = bytes(0xfe, 0x00, 0x42);
        // OpenSSL MD4 with the test secret deadbeef (hex).
        byte[] digest = HexFormat.of().parseHex("bbabe79247f17022a70c1b9fec9b2966");

        LengthExtensionResult correct =
                Md4LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 4, append));
        LengthExtensionResult incorrect =
                Md4LengthExtension.extend(
                        LengthExtensionRequest.fromDigestBytes(original, digest, 5, append));

        // Both assumptions reconstruct the same processed block count, but different glue.
        assertArrayEquals(correct.extendedDigestBytes(), incorrect.extendedDigestBytes());
        assertNotEquals(correct.extendedMessage().length, incorrect.extendedMessage().length);

        assertArrayEquals(
                HexFormat.of()
                        .parseHex("00ff80616280" + "00".repeat(46) + "4800000000000000" + "fe0042"),
                correct.extendedMessage());
        assertArrayEquals(
                HexFormat.of()
                        .parseHex("00ff80616280" + "00".repeat(45) + "5000000000000000" + "fe0042"),
                incorrect.extendedMessage());

        // OpenSSL reference digests for the two extended messages using the actual secret.
        assertArrayEquals(
                HexFormat.of().parseHex("281f9ac9edf28833af7d6746a1f5a9bf"),
                correct.extendedDigestBytes());
        assertFalse(
                Arrays.equals(
                        HexFormat.of().parseHex("e4be8429f8f14ee495c11f1ae3fc3ef6"),
                        incorrect.extendedDigestBytes()));
    }

    @ParameterizedTest
    @ValueSource(longs = {-64, -1, 1, 63, 65})
    void testInvalidProcessedLength(long length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md4LengthExtension.continueHash(Md4State.initial(), length, bytes()));
    }

    @Test
    void testNullContinuationInputs() {
        assertThrows(
                NullPointerException.class,
                () -> Md4LengthExtension.continueHash(null, 64, bytes()));
        assertThrows(
                NullPointerException.class,
                () -> Md4LengthExtension.continueHash(Md4State.initial(), 64, null));
    }

    @Test
    void testContinuationLengthOverflow() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 64);
        assertThrows(
                ArithmeticException.class,
                () ->
                        Md4LengthExtension.continueHash(
                                Md4State.initial(), largestAligned, new byte[64]));
    }

    @Test
    void testContinuationWithWrappedBitLength() {
        byte[] append = bytes(0x00, 0xff, 0x80);
        Md4State initial = Md4State.initial();

        // The same synthetic state and appended bytes produce identical final padding when
        // the processed lengths differ by 2^61 bytes (2^64 bits).
        assertEquals(
                Md4LengthExtension.continueHash(initial, 0, append),
                Md4LengthExtension.continueHash(initial, 1L << 61, append));
    }

    @Test
    void testContinuationAtMaximumLongLength() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 64);

        // At Long.MAX_VALUE bytes, the low 64-bit bit length is fffffffffffffff8.
        byte[] finalBlocks = new byte[128];
        finalBlocks[63] = (byte) 0x80;
        byte[] bitLength = HexFormat.of().parseHex("f8ffffffffffffff");
        System.arraycopy(bitLength, 0, finalBlocks, 120, bitLength.length);

        Md4State initial = Md4State.initial();
        Md4State expected =
                Md4Compression.compress(initial, Arrays.copyOfRange(finalBlocks, 0, 64));
        expected = Md4Compression.compress(expected, Arrays.copyOfRange(finalBlocks, 64, 128));

        assertEquals(
                expected, Md4LengthExtension.continueHash(initial, largestAligned, new byte[63]));
    }

    @Test
    void testNullRequest() {
        assertThrows(NullPointerException.class, () -> Md4LengthExtension.extend(null));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 15, 17, 20, 32, 64})
    void testInvalidOriginalDigest(int length) {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[length], 0, bytes());
        assertThrows(IllegalArgumentException.class, () -> Md4LengthExtension.extend(request));
    }

    @Test
    void testOriginalLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(1), new byte[16], Long.MAX_VALUE, bytes());
        assertThrows(ArithmeticException.class, () -> Md4LengthExtension.extend(request));
    }

    @Test
    void testProcessedLengthOverflow() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(), new byte[16], Long.MAX_VALUE, bytes());
        assertThrows(ArithmeticException.class, () -> Md4LengthExtension.extend(request));
    }

    @Test
    void testExtendedLengthOverflow() {
        long largestAligned = Long.MAX_VALUE - (Long.MAX_VALUE % 64);
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(), new byte[16], largestAligned - 9, new byte[64]);
        assertThrows(ArithmeticException.class, () -> Md4LengthExtension.extend(request));
    }

    /** Generates deterministic binary fixture data, matching the OpenSSL reference inputs. */
    private static byte[] pattern(int length, int salt) {
        byte[] data = new byte[length];
        for (int i = 0; i < data.length; i++) {
            // INTENTIONAL NARROWING: Preserve the low eight bits of each generated value.
            data[i] = (byte) (i * 37 + salt);
        }
        return data;
    }
}
