package crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Md5CompressionTest {

    private static final int X = 0x12345678;
    private static final int Y = 0xabcdef01;
    private static final int Z = 0x0f0f0f0f;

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
}
