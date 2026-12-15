package logic;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.HexFormat;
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
}
