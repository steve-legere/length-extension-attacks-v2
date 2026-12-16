package logic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import java.util.List;
import model.HashAlgorithm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DigestValidatorTest {

    @Test
    void testMd5DigestMetadata() {
        assertEquals(16, HashAlgorithm.MD5.digestLengthBytes());
        assertEquals(128, HashAlgorithm.MD5.digestLengthBits());
        assertEquals(32, HashAlgorithm.MD5.digestLengthHex());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "1a97fb6b822bd7dde9fed7e62e0d3869",
                "1A97FB6B822BD7DDE9FED7E62E0D3869",
                "1a97FB6B822bd7DDE9fed7E62e0d3869",
                "  1a97fb6b822bd7dde9fed7e62e0d3869  "
            })
    void testValidDigest(String digest) {
        assertEquals(
                DigestValidator.Status.VALID, DigestValidator.validate(HashAlgorithm.MD5, digest));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\t\n"})
    void testEmptyDigest(String digest) {
        assertEquals(
                DigestValidator.Status.EMPTY, DigestValidator.validate(HashAlgorithm.MD5, digest));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1a97fb6b822bd7dde9fed7e62e0d386z", "123z", "ＦＦ", "1234 5678"})
    void testInvalidCharacters(String digest) {
        assertEquals(
                DigestValidator.Status.INVALID_CHARACTERS,
                DigestValidator.validate(HashAlgorithm.MD5, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 31, 33, 40})
    void testIncorrectLength(int length) {
        String digest = "a".repeat(length);

        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validate(HashAlgorithm.MD5, digest));
    }

    @Test
    void testNullInputs() {
        assertThrows(NullPointerException.class, () -> DigestValidator.validate(null, ""));

        assertThrows(
                NullPointerException.class,
                () -> DigestValidator.validate(HashAlgorithm.MD5, null));

        assertThrows(NullPointerException.class, () -> DigestValidator.isHexadecimal(null));
    }

    @Test
    void testHexadecimalCharacters() {
        assertTrue(DigestValidator.isHexadecimal("0123456789abcdefABCDEF"));

        assertFalse(DigestValidator.isHexadecimal(""));
        assertFalse(DigestValidator.isHexadecimal(" ff "));
        assertFalse(DigestValidator.isHexadecimal("0xff"));
        assertFalse(DigestValidator.isHexadecimal("ＦＦ"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "1a97fb6b822bd7dde9fed7e62e0d3869",
                "1A97FB6B822BD7DDE9FED7E62E0D3869",
                "  1a97fb6b822bd7dde9fed7e62e0d3869  "
            })
    void testMatchingAlgorithmCandidates(String digest) {
        assertEquals(List.of(HashAlgorithm.MD5), DigestValidator.findCandidates(digest));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " \t ", "123z", "ＦＦ", "1234 5678"})
    void testMalformedDigestCandidates(String digest) {
        assertTrue(DigestValidator.findCandidates(digest).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 31, 33})
    void testUnsupportedDigestLengths(int length) {
        String digest = "a".repeat(length);

        assertTrue(DigestValidator.findCandidates(digest).isEmpty());
    }

    @Test
    void testNullDigestCandidates() {
        assertThrows(NullPointerException.class, () -> DigestValidator.findCandidates(null));
    }

    @Test
    void testValidBinaryDigest() {
        byte[] digest = HexFormat.of().parseHex("900150983cd24fb0d6963f7d28e17f72");

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.MD5, digest));
    }

    @Test
    void testEmptyBinaryDigest() {
        assertEquals(
                DigestValidator.Status.EMPTY,
                DigestValidator.validateBytes(HashAlgorithm.MD5, new byte[0]));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 15, 17, 20, 32, 64})
    void testIncorrectBinaryDigestLength(int length) {
        byte[] digest = new byte[length];

        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validateBytes(HashAlgorithm.MD5, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {0x00, 0x01, 0x7f, 0x80, 0xff})
    void testValidBinaryDigestValues(int value) {
        byte[] digest = new byte[16];

        // INTENTIONAL NARROWING: Preserve the supplied unsigned byte value.
        java.util.Arrays.fill(digest, (byte) value);

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.MD5, digest));
    }

    @Test
    void testNullBinaryValidationInputs() {
        assertThrows(
                NullPointerException.class,
                () -> DigestValidator.validateBytes(null, new byte[16]));

        assertThrows(
                NullPointerException.class,
                () -> DigestValidator.validateBytes(HashAlgorithm.MD5, null));
    }

    @Test
    void testBinaryDigestCandidates() {
        byte[] digest = HexFormat.of().parseHex("900150983cd24fb0d6963f7d28e17f72");

        assertEquals(List.of(HashAlgorithm.MD5), DigestValidator.findCandidatesBytes(digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 15, 17, 20, 32, 64})
    void testUnsupportedBinaryDigestCandidates(int length) {
        assertTrue(DigestValidator.findCandidatesBytes(new byte[length]).isEmpty());
    }

    @Test
    void testEmptyBinaryDigestCandidates() {
        assertTrue(DigestValidator.findCandidatesBytes(new byte[0]).isEmpty());
    }

    @Test
    void testBinaryDigestCandidateContentIndependence() {
        byte[] firstDigest = new byte[16];

        byte[] secondDigest = HexFormat.of().parseHex("ffffffffffffffffffffffffffffffff");

        assertEquals(
                DigestValidator.findCandidatesBytes(firstDigest),
                DigestValidator.findCandidatesBytes(secondDigest));
    }

    @Test
    void testNullBinaryDigestCandidates() {
        assertThrows(NullPointerException.class, () -> DigestValidator.findCandidatesBytes(null));
    }
}
