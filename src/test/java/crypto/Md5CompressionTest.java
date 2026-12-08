package crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Md5CompressionTest {

    private static final int X = 0x12345678;
    private static final int Y = 0xabcdef01;
    private static final int Z = 0x0f0f0f0f;

    private static String computeDigest(byte[] message) {
        byte[] padding = Md5Padding.generate(message.length);

        byte[] paddedMessage = Arrays.copyOf(
                message, message.length + padding.length);

        System.arraycopy(
                padding, 0,
                paddedMessage, message.length,
                padding.length);

        Md5State state = Md5State.initial();

        for (int offset = 0; offset < paddedMessage.length; offset += 64) {
            byte[] block = Arrays.copyOfRange(
                    paddedMessage, offset, offset + 64);

            state = Md5Compression.compress(state, block);
        }

        return state.toDigest();
    }

    @Test
    void testF() {
        assertEquals(0x0f0f4f07, Md5Compression.f(X, Y, Z));
    }

    @Test
    void testG() {
        assertEquals(0xa2c4e608, Md5Compression.g(X, Y, Z));
    }

    @Test
    void testH() {
        assertEquals(0xb6f6b676, Md5Compression.h(X, Y, Z));
    }

    @Test
    void testI() {
        assertEquals(0x593919f9, Md5Compression.i(X, Y, Z));
    }

    @Test
    void testRoundConstants() {
        for (int step = 0; step < 64; step++) {
            long expected = (long) (
                    0x1_0000_0000L * StrictMath.abs(StrictMath.sin(step + 1))
            );

            assertEquals(
                    expected,
                    Integer.toUnsignedLong(Md5Compression.roundConstant(step)),
                    "Incorrect round constant at step " + step
            );
        }
    }

    @Test
    void testSingleBlockCompression() {
        byte[] message = "abc".getBytes(StandardCharsets.UTF_8);
        byte[] padding = Md5Padding.generate(message.length);

        byte[] block = Arrays.copyOf(
                message, message.length + padding.length);

        System.arraycopy(
                padding, 0,
                block, message.length,
                padding.length);

        Md5State result = Md5Compression.compress(
                Md5State.initial(), block);

        assertEquals(
                "900150983cd24fb0d6963f7d28e17f72",
                result.toDigest());
    }

    @Test
    void testInvalidBlockLength() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md5Compression.compress(
                        Md5State.initial(), new byte[63]));

        assertThrows(
                IllegalArgumentException.class,
                () -> Md5Compression.compress(
                        Md5State.initial(), new byte[65]));

        assertThrows(
                IllegalArgumentException.class,
                () -> Md5Compression.compress(
                        Md5State.initial(), new byte[0]));
    }

    // RFC 1321 test vectors
    @ParameterizedTest
    @CsvSource({
            "'', d41d8cd98f00b204e9800998ecf8427e",
            "'a', 0cc175b9c0f1b6a831c399e269772661",
            "'abc', 900150983cd24fb0d6963f7d28e17f72",
            "'message digest', f96b697d7cb7938d525a2f31aaf161d0",
            "'abcdefghijklmnopqrstuvwxyz', c3fcd3d76192e4007dfb496cca67e13b",
            "'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', "
                    + "d174ab98d277d9f5a5611c2c9f419d9f",
            "'12345678901234567890123456789012345678901234567890123456789012345678901234567890', "
                    + "57edf4a22be3c955ac49da2e2107b67a"
    })
    void testRfc1321Vectors(String message, String expectedDigest) {
        byte[] bytes = message.getBytes(StandardCharsets.UTF_8);

        assertEquals(expectedDigest, computeDigest(bytes));
    }

    // Independent MD5 reference
    @ParameterizedTest
    @ValueSource(ints = {
            0, 1, 55, 56, 63, 64, 65,
            119, 120, 127, 128, 129, 1024
    })
    void testAgainstJavaMd5(int messageLength)
            throws NoSuchAlgorithmException {

        // Generate reproducible binary test data
        byte[] message = new byte[messageLength];
        new Random(42).nextBytes(message);

        // Compute the reference digest using Java
        MessageDigest md5 = MessageDigest.getInstance("MD5");

        String expected = HexFormat.of()
                .formatHex(md5.digest(message));

        // Compute the digest using our implementation
        String actual = computeDigest(message);

        assertEquals(expected, actual);
    }
}
