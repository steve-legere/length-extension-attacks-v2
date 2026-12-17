package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Sha1CompressionTest {

    @Test
    void testSingleBlockCompression() {
        byte[] block = HexFormat.of().parseHex("61626380" + "00".repeat(52) + "0000000000000018");
        byte[] originalBlock = block.clone();

        Sha1State result = Sha1Compression.compress(Sha1State.initial(), block);

        assertArrayEquals(
                HexFormat.of().parseHex("a9993e364706816aba3e25717850c26c9cd0d89d"),
                result.toDigestBytes());
        assertArrayEquals(originalBlock, block);
    }

    @ParameterizedTest
    @CsvSource({
        "'', da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "abc, a9993e364706816aba3e25717850c26c9cd0d89d",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq, 84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        "The quick brown fox jumps over the lazy dog, 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
    })
    void testKnownVectors(String message, String expectedDigest) {
        assertArrayEquals(
                HexFormat.of().parseHex(expectedDigest),
                hash(message.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void testMillionAReferenceVector() {
        byte[] message = new byte[1_000_000];
        Arrays.fill(message, (byte) 'a');

        assertArrayEquals(
                HexFormat.of().parseHex("34aa973cd4c4daa4f61eeb2bdbad27316534016f"), hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1024, 4096})
    void testAgainstJavaSha1(int length) throws NoSuchAlgorithmException {
        byte[] message = new byte[length];
        new Random(42).nextBytes(message);

        assertArrayEquals(MessageDigest.getInstance("SHA-1").digest(message), hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 63, 65, 128})
    void testInvalidBlockLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha1Compression.compress(Sha1State.initial(), new byte[length]));
    }

    @Test
    void testNullInputs() {
        assertThrows(
                NullPointerException.class, () -> Sha1Compression.compress(null, new byte[64]));
        assertThrows(
                NullPointerException.class,
                () -> Sha1Compression.compress(Sha1State.initial(), null));
    }

    /** Hashes a complete message using the SHA-1 primitives, without length extension. */
    private static byte[] hash(byte[] message) {
        byte[] padding = Sha1Padding.generate(message.length);
        byte[] padded = Arrays.copyOf(message, message.length + padding.length);
        System.arraycopy(padding, 0, padded, message.length, padding.length);

        Sha1State state = Sha1State.initial();

        for (int offset = 0; offset < padded.length; offset += 64) {
            state =
                    Sha1Compression.compress(
                            state, Arrays.copyOfRange(padded, offset, offset + 64));
        }

        return state.toDigestBytes();
    }
}
