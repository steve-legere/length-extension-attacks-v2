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
    void testIncorrectMd5BinaryDigestLength(int length) {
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

        assertEquals(
                List.of(HashAlgorithm.MD4, HashAlgorithm.MD5),
                DigestValidator.findCandidatesBytes(digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 15, 17, 63, 65})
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

    @Test
    void testSha1DigestMetadata() {
        assertEquals(20, HashAlgorithm.SHA1.digestLengthBytes());
        assertEquals(160, HashAlgorithm.SHA1.digestLengthBits());
    }

    @Test
    void testValidSha1BinaryDigest() {
        byte[] digest = HexFormat.of().parseHex("a9993e364706816aba3e25717850c26c9cd0d89d");

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.SHA1, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 16, 19, 21, 32, 64})
    void testIncorrectSha1BinaryDigestLength(int length) {
        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validateBytes(HashAlgorithm.SHA1, new byte[length]));
    }

    @Test
    void testSha1BinaryDigestCandidates() {
        byte[] digest = HexFormat.of().parseHex("a9993e364706816aba3e25717850c26c9cd0d89d");

        assertEquals(List.of(HashAlgorithm.SHA1), DigestValidator.findCandidatesBytes(digest));
    }

    @Test
    void testSha256DigestMetadata() {
        assertEquals(32, HashAlgorithm.SHA256.digestLengthBytes());
        assertEquals(256, HashAlgorithm.SHA256.digestLengthBits());
    }

    @Test
    void testValidSha256BinaryDigest() {
        byte[] digest =
                HexFormat.of()
                        .parseHex(
                                "ba7816bf8f01cfea414140de5dae2223"
                                        + "b00361a396177a9cb410ff61f20015ad");

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.SHA256, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 16, 20, 31, 33, 64})
    void testIncorrectSha256BinaryDigestLength(int length) {
        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validateBytes(HashAlgorithm.SHA256, new byte[length]));
    }

    @Test
    void testSha256BinaryDigestCandidates() {
        assertEquals(
                List.of(HashAlgorithm.SHA256), DigestValidator.findCandidatesBytes(new byte[32]));
    }

    @Test
    void testSha512DigestMetadata() {
        assertEquals(64, HashAlgorithm.SHA512.digestLengthBytes());
        assertEquals(512, HashAlgorithm.SHA512.digestLengthBits());
    }

    @Test
    void testValidSha512BinaryDigest() {
        byte[] digest =
                HexFormat.of()
                        .parseHex(
                                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                                        + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.SHA512, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 16, 20, 32, 63, 65, 128})
    void testIncorrectSha512BinaryDigestLength(int length) {
        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validateBytes(HashAlgorithm.SHA512, new byte[length]));
    }

    @Test
    void testSha512BinaryDigestCandidates() {
        assertEquals(
                List.of(HashAlgorithm.SHA512), DigestValidator.findCandidatesBytes(new byte[64]));
    }

    @Test
    void testMd4DigestMetadata() {
        assertEquals(16, HashAlgorithm.MD4.digestLengthBytes());
        assertEquals(128, HashAlgorithm.MD4.digestLengthBits());
    }

    @Test
    void testValidMd4BinaryDigest() {
        byte[] digest = HexFormat.of().parseHex("a448017aaf21d8525fc10ae87aa6729d");

        assertEquals(
                DigestValidator.Status.VALID,
                DigestValidator.validateBytes(HashAlgorithm.MD4, digest));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 8, 15, 17, 20, 32, 64})
    void testIncorrectMd4BinaryDigestLength(int length) {
        assertEquals(
                DigestValidator.Status.INCORRECT_LENGTH,
                DigestValidator.validateBytes(HashAlgorithm.MD4, new byte[length]));
    }

    @Test
    void testMd4AndMd5BinaryDigestCandidates() {
        byte[] md4Digest = HexFormat.of().parseHex("a448017aaf21d8525fc10ae87aa6729d");

        byte[] md5Digest = HexFormat.of().parseHex("900150983cd24fb0d6963f7d28e17f72");

        List<HashAlgorithm> expected = List.of(HashAlgorithm.MD4, HashAlgorithm.MD5);

        assertEquals(expected, DigestValidator.findCandidatesBytes(md4Digest));
        assertEquals(expected, DigestValidator.findCandidatesBytes(md5Digest));
    }
}
