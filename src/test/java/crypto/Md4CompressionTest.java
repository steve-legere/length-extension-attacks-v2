package crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Md4CompressionTest {

    @Test
    void testSingleBlockCompression() {
        byte[] block = HexFormat.of().parseHex("61626380" + "00".repeat(52) + "1800000000000000");
        byte[] originalBlock = block.clone();

        Md4State result = Md4Compression.compress(Md4State.initial(), block);

        assertArrayEquals(
                HexFormat.of().parseHex("a448017aaf21d8525fc10ae87aa6729d"),
                result.toDigestBytes());
        assertArrayEquals(originalBlock, block);
    }

    @ParameterizedTest
    @CsvSource({
        "'', 31d6cfe0d16ae931b73c59d7e0c089c0",
        "a, bde52cb31de33e46245e05fbdbd6fb24",
        "abc, a448017aaf21d8525fc10ae87aa6729d",
        "message digest, d9130a8164549fe818874806e1c7014b",
        "abcdefghijklmnopqrstuvwxyz, d79e1c308aa5bbcdeea8ed63df412da9",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789, 043f8582f241db351ce627e153e7f0e4",
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890, e33b4ddc9c38f2199c3e7b164fcc0536"
    })
    void testRfc1320Vectors(String message, String expectedDigest) {
        assertArrayEquals(
                HexFormat.of().parseHex(expectedDigest),
                hash(message.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void testMillionAReferenceVector() {
        byte[] message = new byte[1_000_000];
        Arrays.fill(message, (byte) 'a');

        assertArrayEquals(
                HexFormat.of().parseHex("bbce80cc6bb65e5c6745e30d4eeca9a4"), hash(message));
    }

    // Expected digests generated independently with OpenSSL's legacy MD4 provider.
    @ParameterizedTest
    @CsvSource({
        "0, 31d6cfe0d16ae931b73c59d7e0c089c0",
        "1, 1c1336db7880f8c35ea344663f51ef5d",
        "2, 5f5e13b59ce79cba687d6bbdb788bfc0",
        "54, bb0fd0d8a500f208cde03eaa2c4953e7",
        "55, d3d1a6e9aa60b01d28d8937e9ca7e011",
        "56, 6deb1b090f5598c02b6b5c0c9480a1cd",
        "63, 7307b0ac1ee7350263908e4b5347a9a6",
        "64, e147b7dfeada225bd3e2d523efc74c07",
        "65, 754e9130499954799825cf0e41039d72",
        "119, 8f61ff7d14bf07d85f372791b9fe07a2",
        "120, eaa152c183286b40ef0a09709f6a5951",
        "127, 42cf05d1842112800f709e74ce0f5310",
        "128, 34cb7fc04c601a5eb11de36a667f1e7c",
        "129, f31b978f1b82edadc9f4cbdf37de71ce",
        "255, 7d4ca478919d96bb544bec6065c698bd",
        "256, ee09b27ee7946ad6d43a7fc5c35845a9",
        "1024, e329b1f8039f8d33267f0d5e33690e05",
        "4096, c413fb190aaa97c7bd94360ad5c1280b"
    })
    void testIndependentBinaryVectors(int length, String expectedDigest) {
        byte[] message = new byte[length];
        for (int i = 0; i < message.length; i++) {
            // INTENTIONAL NARROWING: Generate a deterministic binary byte pattern.
            message[i] = (byte) (i * 37 + 0x80);
        }

        assertArrayEquals(HexFormat.of().parseHex(expectedDigest), hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 63, 65, 128})
    void testInvalidBlockLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md4Compression.compress(Md4State.initial(), new byte[length]));
    }

    @Test
    void testNullInputs() {
        assertThrows(NullPointerException.class, () -> Md4Compression.compress(null, new byte[64]));
        assertThrows(
                NullPointerException.class,
                () -> Md4Compression.compress(Md4State.initial(), null));
    }

    /** Hashes a complete message using the MD4 primitives, without length extension. */
    private static byte[] hash(byte[] message) {
        byte[] padding = Md4Padding.generate(message.length);
        byte[] padded = Arrays.copyOf(message, message.length + padding.length);
        System.arraycopy(padding, 0, padded, message.length, padding.length);

        Md4State state = Md4State.initial();

        for (int offset = 0; offset < padded.length; offset += 64) {
            state = Md4Compression.compress(state, Arrays.copyOfRange(padded, offset, offset + 64));
        }

        return state.toDigestBytes();
    }
}
