package logic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static util.Bytes.bytes;

import java.util.HexFormat;
import model.DataEncoding;
import model.HashAlgorithm;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;
import org.junit.jupiter.api.Test;

class LengthExtensionServiceTest {

    private final LengthExtensionService service = new LengthExtensionService();

    @Test
    void testMd5Delegation() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(0x00, 0xff, 0x80, 0x61, 0x62),
                        HexFormat.of().parseHex("912679331fa3047d4ddd866c03e3056f"),
                        4,
                        bytes(0xfe, 0x00, 0x42));

        LengthExtensionResult result = service.extend(HashAlgorithm.MD5, request);

        byte[] expectedMessage =
                HexFormat.of()
                        .parseHex("00ff80616280" + "00".repeat(46) + "4800000000000000" + "fe0042");

        byte[] expectedDigest = HexFormat.of().parseHex("50e5297800ba819586a8998b88fc344c");

        assertArrayEquals(expectedMessage, result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testNullAlgorithm() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        bytes(),
                        HexFormat.of().parseHex("d41d8cd98f00b204e9800998ecf8427e"),
                        0,
                        bytes());

        assertThrows(NullPointerException.class, () -> service.extend(null, request));
    }

    @Test
    void testNullRequest() {
        assertThrows(NullPointerException.class, () -> service.extend(HashAlgorithm.MD5, null));
    }

    @Test
    void testInvalidDigest() {
        LengthExtensionRequest shortDigest =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[15], 0, bytes());

        LengthExtensionRequest longDigest =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[17], 0, bytes());

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.MD5, shortDigest));

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.MD5, longDigest));
    }

    @Test
    void testSha1Delegation() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest"),
                        HexFormat.of().parseHex("a664156e65e35a3b60e094a34df4f665d3b00198"),
                        6,
                        BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));

        LengthExtensionResult result = service.extend(HashAlgorithm.SHA1, request);

        byte[] expectedMessage =
                HexFormat.of()
                        .parseHex(
                                "546869734973415465737480"
                                        + "00".repeat(38)
                                        + "0000000000000088"
                                        + "30313233343536373839");

        byte[] expectedDigest = HexFormat.of().parseHex("56f426cab988fd8baf015fcc0c0d909336431ab4");

        assertArrayEquals(expectedMessage, result.extendedMessage());

        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testCrossAlgorithmDigestRejection() {
        LengthExtensionRequest md5Request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[16], 0, bytes());

        LengthExtensionRequest sha1Request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[20], 0, bytes());

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.SHA1, md5Request));

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.MD5, sha1Request));
    }

    @Test
    void testSha256Delegation() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(
                        BinaryCodec.decode(DataEncoding.UTF8, "ThisIsATest"),
                        HexFormat.of()
                                .parseHex(
                                        "62c28c0673f518d20281260eba331b7f7"
                                                + "cf48de9979fdd1176ea85dee3aa0d23"),
                        6,
                        BinaryCodec.decode(DataEncoding.UTF8, "0123456789"));

        LengthExtensionResult result = service.extend(HashAlgorithm.SHA256, request);

        byte[] expectedMessage =
                HexFormat.of()
                        .parseHex(
                                "546869734973415465737480"
                                        + "00".repeat(38)
                                        + "0000000000000088"
                                        + "30313233343536373839");

        byte[] expectedDigest =
                HexFormat.of()
                        .parseHex(
                                "92e6c28c0309fa12c3b79350b6d79a6e"
                                        + "3a4641b605fe29905d7f295ee3ef5153");

        assertArrayEquals(expectedMessage, result.extendedMessage());

        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testSha256CrossAlgorithmDigestRejection() {
        LengthExtensionRequest md5Request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[16], 0, bytes());

        LengthExtensionRequest sha1Request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[20], 0, bytes());

        LengthExtensionRequest sha256Request =
                LengthExtensionRequest.fromDigestBytes(bytes(), new byte[32], 0, bytes());

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.SHA256, md5Request));

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.SHA256, sha1Request));

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.MD5, sha256Request));

        assertThrows(
                IllegalArgumentException.class,
                () -> service.extend(HashAlgorithm.SHA1, sha256Request));
    }
}
