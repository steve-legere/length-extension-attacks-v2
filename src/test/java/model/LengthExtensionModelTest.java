package model;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class LengthExtensionModelTest {

    private static final String DIGEST = "900150983cd24fb0d6963f7d28e17f72";

    @Test
    void testRequestCreation() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(1, 2, 3), digest, 16, bytes(4, 5, 6));

        assertArrayEquals(bytes(1, 2, 3), request.originalMessage());
        assertArrayEquals(digest, request.originalDigestBytes());
        assertEquals(16L, request.secretLength());
        assertArrayEquals(bytes(4, 5, 6), request.appendData());
    }

    @Test
    void testNegativeSecretLength() {
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        LengthExtensionRequest.fromDigestBytes(
                                bytes(), HexFormat.of().parseHex(DIGEST), -1, bytes()));
    }

    @Test
    void testNullRequestInputs() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        assertThrows(
                NullPointerException.class,
                () -> LengthExtensionRequest.fromDigestBytes(null, digest, 16, bytes()));

        assertThrows(
                NullPointerException.class,
                () -> LengthExtensionRequest.fromDigestBytes(bytes(), null, 16, bytes()));

        assertThrows(
                NullPointerException.class,
                () -> LengthExtensionRequest.fromDigestBytes(bytes(), digest, 16, null));
    }

    @Test
    void testRequestDefensiveCopying() {
        byte[] message = bytes(1, 2, 3);
        byte[] digest = HexFormat.of().parseHex(DIGEST);
        byte[] appendData = bytes(4, 5, 6);

        byte[] expectedDigest = digest.clone();

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(message, digest, 16, appendData);

        // Attempt to modify the original arrays.
        message[0] = 99;
        digest[0] = 0x00;
        appendData[0] = 99;

        assertArrayEquals(bytes(1, 2, 3), request.originalMessage());
        assertArrayEquals(expectedDigest, request.originalDigestBytes());
        assertArrayEquals(bytes(4, 5, 6), request.appendData());

        // Attempt to modify arrays through the accessors.
        request.originalMessage()[0] = 99;
        request.originalDigestBytes()[0] = 0x00;
        request.appendData()[0] = 99;

        assertArrayEquals(bytes(1, 2, 3), request.originalMessage());
        assertArrayEquals(expectedDigest, request.originalDigestBytes());
        assertArrayEquals(bytes(4, 5, 6), request.appendData());
    }

    @Test
    void testResultCreation() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        LengthExtensionResult result =
                LengthExtensionResult.fromDigestBytes(bytes(1, 2, 3), digest);

        assertArrayEquals(bytes(1, 2, 3), result.extendedMessage());
        assertArrayEquals(digest, result.extendedDigestBytes());
    }

    @Test
    void testResultDefensiveCopying() {
        byte[] message = bytes(1, 2, 3);
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        byte[] expectedDigest = digest.clone();

        LengthExtensionResult result = LengthExtensionResult.fromDigestBytes(message, digest);

        // Attempt to modify the original arrays.
        message[0] = 99;
        digest[0] = 0x00;

        assertArrayEquals(bytes(1, 2, 3), result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());

        // Attempt to modify arrays through the accessors.
        result.extendedMessage()[0] = 99;
        result.extendedDigestBytes()[0] = 0x00;

        assertArrayEquals(bytes(1, 2, 3), result.extendedMessage());
        assertArrayEquals(expectedDigest, result.extendedDigestBytes());
    }

    @Test
    void testNullResultInputs() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        assertThrows(
                NullPointerException.class,
                () -> LengthExtensionResult.fromDigestBytes(null, digest));

        assertThrows(
                NullPointerException.class,
                () -> LengthExtensionResult.fromDigestBytes(bytes(), null));
    }

    @Test
    void testRequestBinaryDigestPreservation() {
        byte[] digest = bytes(0x00, 0xff, 0x80, 0xab);

        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), digest, 0, bytes());

        assertArrayEquals(digest, request.originalDigestBytes());
    }

    @Test
    void testResultBinaryDigestPreservation() {
        byte[] digest = bytes(0x00, 0xff, 0x80, 0xab);

        LengthExtensionResult result = LengthExtensionResult.fromDigestBytes(bytes(), digest);

        assertArrayEquals(digest, result.extendedDigestBytes());
    }

    @Test
    void testEmptyComponents() {
        LengthExtensionRequest request =
                LengthExtensionRequest.fromDigestBytes(bytes(), bytes(), 0, bytes());

        LengthExtensionResult result = LengthExtensionResult.fromDigestBytes(bytes(), bytes());

        assertArrayEquals(bytes(), request.originalMessage());
        assertArrayEquals(bytes(), request.originalDigestBytes());
        assertEquals(0L, request.secretLength());
        assertArrayEquals(bytes(), request.appendData());

        assertArrayEquals(bytes(), result.extendedMessage());
        assertArrayEquals(bytes(), result.extendedDigestBytes());
    }
}
