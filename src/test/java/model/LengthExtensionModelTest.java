package model;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class LengthExtensionModelTest {

    private static final String DIGEST = "900150983cd24fb0d6963f7d28e17f72";

    @Test
    void testRequestCreation() {
        LengthExtensionRequest request =
                new LengthExtensionRequest(new byte[] {1, 2, 3}, DIGEST, 16, new byte[] {4, 5, 6});

        assertArrayEquals(new byte[] {1, 2, 3}, request.originalMessage());
        assertEquals(DIGEST, request.originalDigest());
        assertEquals(16, request.secretLength());
        assertArrayEquals(new byte[] {4, 5, 6}, request.appendData());
    }

    @Test
    void testNegativeSecretLength() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new LengthExtensionRequest(new byte[0], DIGEST, -1, new byte[0]));
    }

    @Test
    void testNullRequestInputs() {
        assertThrows(
                NullPointerException.class,
                () -> new LengthExtensionRequest(null, DIGEST, 16, new byte[0]));

        assertThrows(
                NullPointerException.class,
                () -> new LengthExtensionRequest(new byte[0], null, 16, new byte[0]));

        assertThrows(
                NullPointerException.class,
                () -> new LengthExtensionRequest(new byte[0], DIGEST, 16, null));
    }

    @Test
    void testRequestDefensiveCopying() {
        byte[] message = {1, 2, 3};
        byte[] appendData = {4, 5, 6};

        LengthExtensionRequest request =
                new LengthExtensionRequest(message, DIGEST, 16, appendData);

        // Attempt to modify the original arrays
        message[0] = 99;
        appendData[0] = 99;

        assertArrayEquals(new byte[] {1, 2, 3}, request.originalMessage());
        assertArrayEquals(new byte[] {4, 5, 6}, request.appendData());

        // Attempt to modify arrays through the accessors
        request.originalMessage()[0] = 99;
        request.appendData()[0] = 99;

        assertArrayEquals(new byte[] {1, 2, 3}, request.originalMessage());
        assertArrayEquals(new byte[] {4, 5, 6}, request.appendData());
    }

    @Test
    void testResultCreation() {
        LengthExtensionResult result = new LengthExtensionResult(new byte[] {1, 2, 3}, DIGEST);

        assertArrayEquals(new byte[] {1, 2, 3}, result.extendedMessage());
        assertEquals(DIGEST, result.extendedDigest());
    }

    @Test
    void testResultDefensiveCopying() {
        byte[] message = {1, 2, 3};

        LengthExtensionResult result = new LengthExtensionResult(message, DIGEST);

        message[0] = 99;

        assertArrayEquals(new byte[] {1, 2, 3}, result.extendedMessage());

        result.extendedMessage()[0] = 99;

        assertArrayEquals(new byte[] {1, 2, 3}, result.extendedMessage());
    }

    @Test
    void testNullResultInputs() {
        assertThrows(NullPointerException.class, () -> new LengthExtensionResult(null, DIGEST));

        assertThrows(
                NullPointerException.class, () -> new LengthExtensionResult(new byte[0], null));
    }
}
